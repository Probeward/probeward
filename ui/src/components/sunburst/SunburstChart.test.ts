import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import { sampleTree, status, treeFrom, ups } from '@/lib/testData'
import type { TreeResponse } from '@/api/types'
import { buildTree, nodeKey } from '@/lib/treeModel'
import { useTreeStore } from '@/stores/tree'
import { useTreeViewStore } from '@/stores/treeView'
import SunburstChart from './SunburstChart.vue'

// The test DOM lays nothing out, so give every element the size of a desktop chart.
beforeEach(() => {
  vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(640)
  vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockReturnValue(640)
})
afterEach(() => {
  vi.restoreAllMocks()
  document.body.innerHTML = ''
})

async function mountChart(data: TreeResponse = sampleTree()) {
  setActivePinia(createPinia())
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/sensors-page/:id', name: 'sensor', component: { template: '<div />' } },
      { path: '/:p(.*)*', name: 'any', component: { template: '<div />' } },
    ],
  })
  const tree = useTreeStore()
  tree.built = buildTree(data)
  const w = mount(SunburstChart, { global: { plugins: [router] }, attachTo: document.body })
  await flushPromises()
  return { w, tree, router, shared: useTreeViewStore() }
}

const arc = (w: VueWrapper, key: string) => w.find(`[data-arc="${key}"]`)
const focused = () => document.activeElement?.getAttribute('data-arc') ?? null
async function press(w: VueWrapper, key: string, extra: KeyboardEventInit = {}) {
  const el = document.activeElement as HTMLElement
  el.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...extra }))
  await flushPromises()
  await nextTick()
  return w
}

describe('the sunburst chart', () => {
  it('is a tree of named arcs with one tab stop', async () => {
    const { w } = await mountChart()
    const svg = w.find('[data-testid="sunburst"]')
    expect(svg.attributes('role')).toBe('tree')
    // With only one probe, the chart is drawn round it rather than giving it a full ring.
    expect(svg.attributes('aria-label')).toBe('Overview of probe Local probe')
    const items = w.findAll('[role="treeitem"]')
    // Two groups, three devices, four sensors.
    expect(items.length).toBe(9)
    expect(items.filter((i) => i.attributes('tabindex') === '0')).toHaveLength(1)
    expect(arc(w, 'group:g1').attributes('aria-label')).toBe(
      'Group Servers: 1 down, 1 warning, 1 up',
    )
    expect(arc(w, 'group:g1').attributes()).toMatchObject({
      'aria-level': '1',
      'aria-posinset': '1',
      'aria-setsize': '2',
      'aria-expanded': 'true',
    })
    expect(arc(w, 'sensor:s4').attributes('aria-label')).toBe('Sensor Ping: unknown')
    // The pattern carries the state as well as the colour.
    expect(arc(w, 'device:d2').attributes('fill')).toBe('url(#sb-fill-down)')
  })

  it('draws a container as its share of each state, still as one item', async () => {
    const { w } = await mountChart()
    const g1 = arc(w, 'group:g1')
    expect(g1.attributes('fill')).toBe('transparent')
    expect(g1.attributes('role')).toBe('treeitem')
    // The segments are drawn just before their arc, in its devices' order, and are not items.
    const all = w.findAll('[data-testid="arc-segment"]')
    expect(all.length).toBeGreaterThan(0)
    for (const s of all) {
      expect(s.attributes('aria-hidden')).toBe('true')
      expect(s.attributes('role')).toBeUndefined()
      expect(s.attributes('tabindex')).toBeUndefined()
    }
    let el = g1.element.previousElementSibling
    const states: string[] = []
    while (el && el.getAttribute('data-testid') === 'arc-segment') {
      states.unshift(el.getAttribute('data-state')!)
      el = el.previousElementSibling
    }
    expect(states).toEqual(['warning', 'up', 'down'])
    // A sensor is never stacked.
    expect(arc(w, 'sensor:s4').attributes('fill')).toBe('url(#sb-fill-unknown)')
  })

  it('draws a curved label afresh along its arc when the arcs move without animation', async () => {
    // With reduced motion the arcs jump, and the labels are not unmounted for an animation; a
    // browser may keep laying out a reused textPath along the path it followed before.
    vi.stubGlobal('matchMedia', (q: string) => ({ matches: q.includes('reduce'), media: q }))
    const spec = (n: number) =>
      treeFrom([
        { name: 'Sites', children: [{ name: 'alpha.example', sensors: ups(1) }] },
        { name: 'Home', children: [{ name: 'beta.example', sensors: ups(n) }] },
      ])
    const { w, tree } = await mountChart(spec(4))
    const label = () =>
      w.findAll('textPath').find((t) => t.text() === 'alpha.example')!.element.parentElement!
    const before = label()
    const id = 'sb-lp-device_3a_alpha_2e_example'
    const oldPath = document.getElementById(id)!.getAttribute('d')
    tree.built = buildTree(spec(1))
    await flushPromises()
    const after = label()
    // Drawn afresh, following its arc's baseline by an id that belongs to the arc.
    expect(after).not.toBe(before)
    expect(after.querySelector('textPath')!.getAttribute('href')).toBe(`#${id}`)
    expect(document.getElementById(id)!.getAttribute('d')).not.toBe(oldPath)
    vi.unstubAllGlobals()
  })

  it('moves round a ring, out, in, and to the ends with the keys', async () => {
    const { w } = await mountChart()
    ;(arc(w, 'group:g1').element as SVGElement).focus()
    expect(focused()).toBe('group:g1')
    await press(w, 'ArrowRight')
    expect(focused()).toBe('group:g2')
    await press(w, 'ArrowRight')
    expect(focused()).toBe('group:g1')
    await press(w, 'ArrowLeft')
    expect(focused()).toBe('group:g2')
    await press(w, 'ArrowUp')
    expect(focused()).toBe('device:d3')
    await press(w, 'ArrowDown')
    expect(focused()).toBe('group:g2')
    await press(w, 'Home')
    expect(focused()).toBe('group:g1')
    await press(w, 'End')
    expect(focused()).toBe('group:g2')
    expect(arc(w, 'group:g2').attributes('tabindex')).toBe('0')
    expect(w.find('[data-testid="sunburst-focus"]').exists()).toBe(true)
  })

  it('zooms in with Enter and out with Escape, keeping focus on the branch', async () => {
    const { w, shared } = await mountChart()
    ;(arc(w, 'group:g1').element as SVGElement).focus()
    await press(w, 'Enter')
    expect(shared.zoomKey).toBe('group:g1')
    expect(w.find('[data-testid="sunburst"]').attributes('aria-label')).toBe(
      'Overview of group Servers',
    )
    // The other branch leaves the picture, hidden from assistive technology as it goes.
    const g2 = arc(w, 'group:g2')
    expect(!g2.exists() || g2.attributes('aria-hidden') === 'true').toBe(true)
    await vi.waitFor(() => expect(focused()).toBe('device:d1'))
    // Out to the only probe, which is the whole tree; there is nothing further out.
    await press(w, 'Escape')
    expect(shared.zoomKey).toBe(null)
    expect(shared.rootKey).toBe('probe:p')
    await vi.waitFor(() => expect(focused()).toBe('group:g1'))
    await press(w, 'Escape')
    expect(shared.zoomKey).toBe(null)
    expect(focused()).toBe('group:g1')
  })

  it('selects on a click and drills down on a double click', async () => {
    const { w, router, shared } = await mountChart()
    await arc(w, 'group:g1').trigger('click')
    expect(shared.selectedKey).toBe('group:g1')
    expect(shared.zoomKey).toBe(null)
    await arc(w, 'group:g1').trigger('dblclick')
    expect(shared.zoomKey).toBe('group:g1')
    await flushPromises()
    // A sensor has nothing below it: one click keeps the page, two open the sensor's.
    await vi.waitFor(() => expect(arc(w, 'sensor:s1').exists()).toBe(true))
    await arc(w, 'sensor:s1').trigger('click')
    await flushPromises()
    expect(shared.selectedKey).toBe('sensor:s1')
    expect(router.currentRoute.value.path).toBe('/')
    await arc(w, 'sensor:s1').trigger('dblclick')
    await flushPromises()
    expect(router.currentRoute.value.path).toBe('/sensors-page/s1')
  })

  it('selects what a right click opens the menu on, the centre included', async () => {
    const { w, shared } = await mountChart()
    await arc(w, 'group:g1').trigger('contextmenu')
    expect(shared.selectedKey).toBe('group:g1')
    await arc(w, 'device:d3').trigger('contextmenu')
    expect(shared.selectedKey).toBe('device:d3')
    expect(shared.zoomKey).toBe(null)
    await w.find('[data-testid="sunburst-hub"]').trigger('contextmenu')
    expect(shared.selectedKey).toBe(nodeKey('probe', 'p'))
  })

  it('selects with Space without zooming', async () => {
    const { w, shared } = await mountChart()
    ;(arc(w, 'group:g1').element as SVGElement).focus()
    await press(w, ' ')
    expect(shared.selectedKey).toBe('group:g1')
    expect(shared.zoomKey).toBe(null)
  })

  it('dims what a search or a filter leaves out, and removes nothing', async () => {
    const { w, shared } = await mountChart()
    shared.text = 'sw-01'
    await nextTick()
    expect(arc(w, 'group:g1').classes()).toContain('sb-dim')
    expect(arc(w, 'device:d1').classes()).toContain('sb-dim')
    expect(arc(w, 'group:g2').classes()).not.toContain('sb-dim')
    expect(arc(w, 'device:d3').classes()).not.toContain('sb-dim')
    shared.text = ''
    shared.toggleLevel('down')
    await nextTick()
    expect(arc(w, 'device:d2').classes()).not.toContain('sb-dim')
    expect(arc(w, 'device:d1').classes()).toContain('sb-dim')
    expect(w.findAll('[role="treeitem"]').length).toBe(9)
  })

  it('shows the counts in the middle in words as well as colour', async () => {
    const { w, shared } = await mountChart()
    const hub = w.find('[data-testid="sunburst-hub"]')
    expect(hub.text()).toContain('Local probe')
    // Nothing above the only probe to zoom out to: the centre selects the probe instead, as it
    // has no arc of its own.
    const button = hub.find('button')
    expect(button.attributes('aria-label')).toBe('Select probe Local probe')
    expect(button.attributes('aria-pressed')).toBe('false')
    await button.trigger('click')
    expect(shared.selectedKey).toBe(nodeKey('probe', 'p'))
    expect(shared.rootKey).toBe(nodeKey('probe', 'p'))
    expect(button.attributes('aria-pressed')).toBe('true')
    expect(hub.text()).toMatch(/4 sensors/)
    expect(hub.find('[data-testid="hub-counts"]').text()).toBe('1Down1Warning1Unknown1Up')
  })

  it('draws suppressed sensors faint and counts them apart from the real problems', async () => {
    const sup = () => status({ freshness: 'collection_failure', suppressed: true })
    const { w } = await mountChart(
      treeFrom([
        {
          name: 'Branch',
          children: [
            { name: 'router', sensors: [status({ health: 'down' }), ...ups(3)] },
            { name: 'pc', sensors: [sup(), sup(), sup()] },
          ],
        },
      ]),
    )
    expect(arc(w, 'device:pc').classes()).toContain('sb-quiet')
    expect(arc(w, 'device:router').classes()).not.toContain('sb-quiet')
    expect(w.find('[data-testid="hub-counts"]').text()).toBe('1Down3Suppressed3Up')
  })
})
