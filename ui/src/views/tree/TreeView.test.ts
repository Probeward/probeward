import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import { sampleTree } from '@/lib/testData'
import { buildTree, nodeKey } from '@/lib/treeModel'
import { VIEW_KEY } from '@/lib/treeViewState'
import { useTreeStore } from '@/stores/tree'
import { useTreeViewStore } from '@/stores/treeView'
import TreeView from './TreeView.vue'

beforeEach(() => {
  localStorage.clear()
  vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(800)
  vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockReturnValue(600)
})
afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  document.body.innerHTML = ''
})

async function open(path: string) {
  setActivePinia(createPinia())
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/tree', name: 'tree', component: TreeView },
      // The list's rows link to each kind's page.
      ...['probe', 'group', 'device', 'sensor', 'alarm'].map((name) => ({
        path: `/${name}/:id`,
        name,
        component: { template: '<div />' },
      })),
    ],
  })
  useTreeStore().built = buildTree(sampleTree())
  await router.push(path)
  const w = mount({ template: '<RouterView />' }, { global: { plugins: [router] } })
  await flushPromises()
  return { w, router, shared: useTreeViewStore() }
}

describe('the tree page view switch', () => {
  it('shows the sunburst to someone who never chose, and says so in the address', async () => {
    const { w, router } = await open('/tree')
    expect(w.find('[data-testid="sunburst-view"]').exists()).toBe(true)
    expect(w.find('[data-testid="tree"]').exists()).toBe(false)
    expect(router.currentRoute.value.query.view).toBe('sunburst')
  })

  it('remembers a choice in this browser', async () => {
    const first = await open('/tree')
    await first.w.find('[data-testid="view-list"]').trigger('click')
    await flushPromises()
    expect(first.w.find('[data-testid="tree"]').exists()).toBe(true)
    expect(first.router.currentRoute.value.query.view).toBe('list')
    expect(localStorage.getItem(VIEW_KEY)).toBe('list')
    first.w.unmount()

    const again = await open('/tree')
    expect(again.w.find('[data-testid="tree"]').exists()).toBe(true)
  })

  it('opens what a link names without changing the remembered choice', async () => {
    localStorage.setItem(VIEW_KEY, 'list')
    const { w, shared } = await open(`/tree?view=sunburst&zoom=${nodeKey('group', 'g1')}`)
    expect(w.find('[data-testid="sunburst-view"]').exists()).toBe(true)
    expect(shared.zoomKey).toBe(nodeKey('group', 'g1'))
    expect(w.find('[data-testid="sunburst-crumbs"]').text()).toContain('Servers')
    expect(localStorage.getItem(VIEW_KEY)).toBe('list')
  })

  it('opens the list from an earlier link and rewrites the address to its new name', async () => {
    const { w, router } = await open('/tree?view=tree')
    expect(w.find('[data-testid="tree"]').exists()).toBe(true)
    expect(router.currentRoute.value.query.view).toBe('list')
  })

  it('works when the browser refuses storage', async () => {
    const blocked = () => {
      throw new Error('blocked')
    }
    vi.stubGlobal('localStorage', { getItem: blocked, setItem: blocked, clear: blocked })
    const { w } = await open('/tree')
    expect(w.find('[data-testid="sunburst-view"]').exists()).toBe(true)
    await w.find('[data-testid="view-list"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="tree"]').exists()).toBe(true)
  })

  it('leaves the status chips to the list, as the sunburst counts states in its legend', async () => {
    const { w } = await open('/tree?view=sunburst')
    expect(w.find('[data-testid="filter-down"]').exists()).toBe(false)
    expect(w.find('[data-testid="filter-paused"]').exists()).toBe(false)
    expect(w.find('[data-testid="tree-filter"]').exists()).toBe(true)
    expect(w.find('[data-testid="problems-only"]').exists()).toBe(true)

    await w.find('[data-testid="view-list"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="filter-down"]').exists()).toBe(true)
    expect(w.find('[data-testid="filter-paused"]').exists()).toBe(true)
    expect(w.find('[data-testid="problems-only"]').exists()).toBe(false)
  })

  it('keeps the selection and opens the zoomed branch in the list', async () => {
    const { w, shared } = await open(`/tree?view=sunburst&zoom=${nodeKey('device', 'd2')}`)
    shared.select(nodeKey('sensor', 's3'))
    await w.find('[data-testid="view-list"]').trigger('click')
    await flushPromises()
    expect(shared.selectedKey).toBe(nodeKey('sensor', 's3'))
    const expanded = useTreeStore().expanded
    for (const k of [nodeKey('probe', 'p'), nodeKey('group', 'g1'), nodeKey('device', 'd2')])
      expect(expanded.has(k)).toBe(true)
  })
})
