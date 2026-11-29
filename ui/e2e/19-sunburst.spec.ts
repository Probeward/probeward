import type { Locator, Page } from '@playwright/test'
import { ADMIN_PASSWORD, ADMIN_USER } from './harness'
import { expect, login, test } from './fixtures'
import { NAMES, sensorNamed, startWebTarget, statusOf, stopWebTarget, treeOf } from './runtime'

// The overview on the tree page, against the runtime data the specs before it built: the
// default view, the switch to the list, zooming, the shared context menu and live colour.

test.describe.configure({ mode: 'serial' })

let sensorKey = ''
let deviceKey = ''
let groupKey = ''

test.afterAll(async () => {
  // The screenshots after this spec stop the target themselves; leave it running.
  await startWebTarget()
})

const chart = (page: Page) => page.getByTestId('sunburst')
const arc = (page: Page, key: string) => chart(page).locator(`[data-arc="${key}"]`)

/**
 * Clicks an arc at a point inside it. The centre of an arc's bounding box can lie on another
 * arc, so the chart publishes a point within each one.
 */
async function clickArc(page: Page, a: Locator, how: 'left' | 'right' | 'double' = 'left') {
  const box = (await chart(page).boundingBox())!
  const [x, y] = (await a.getAttribute('data-point'))!.split(',').map(Number)
  if (how === 'double') await page.mouse.dblclick(box.x + x!, box.y + y!)
  else await page.mouse.click(box.x + x!, box.y + y!, { button: how })
}

const focusedArc = (page: Page) =>
  page.evaluate(() => document.activeElement?.getAttribute('data-arc') ?? null)

test('the sunburst is the default, and the list keeps the selection', async ({ page }) => {
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  const sensor = await sensorNamed(page.request, NAMES.http)
  const tree = await treeOf(page.request)
  const device = tree.devices.find((d) => d.id === sensor.device_id)!
  const group = tree.groups.find((g) => g.name === NAMES.group)!
  sensorKey = `sensor:${sensor.id}`
  deviceKey = `device:${device.id}`
  groupKey = `group:${group.id}`

  await page.goto('/tree')
  await expect(chart(page)).toBeVisible()
  await expect(page).toHaveURL(/view=sunburst/)
  await expect(page.getByTestId('view-sunburst')).toHaveAttribute('aria-pressed', 'true')
  await expect(arc(page, groupKey)).toHaveAttribute('aria-label', /^Group Local services: /)

  // One click selects without zooming; a double click drills into the device.
  const overview = (await chart(page).getAttribute('aria-label'))!
  await clickArc(page, arc(page, deviceKey))
  await expect(arc(page, deviceKey)).toHaveAttribute('aria-selected', 'true')
  await expect(page.getByTestId('open-selected')).toHaveText('Open device page')
  await expect(chart(page)).toHaveAttribute('aria-label', overview)
  // Long enough after the first click not to make a double click of the next pair.
  await page.waitForTimeout(600)
  await clickArc(page, arc(page, deviceKey), 'double')
  await expect(chart(page)).toHaveAttribute('aria-label', `Overview of device ${device.name}`)
  await clickArc(page, arc(page, sensorKey))
  await expect(page.getByTestId('selection')).toContainText(NAMES.http)
  await expect(arc(page, sensorKey)).toHaveAttribute('aria-selected', 'true')

  await page.getByTestId('view-list').click()
  await expect(page).toHaveURL(/view=list/)
  const row = page.locator(`[data-key="${sensorKey}"]`)
  await expect(row).toBeVisible()
  await expect(row).toHaveAttribute('tabindex', '0')

  // The choice is this browser's from now on.
  await page.goto('/tree')
  await expect(page.getByTestId('tree')).toBeVisible()
  await page.getByTestId('view-sunburst').click()
  await expect(chart(page)).toBeVisible()
  await page.goto('/tree')
  await expect(chart(page)).toBeVisible()
})

test('zoom in and out with the mouse and with the keyboard', async ({ page }) => {
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  const probes = (await treeOf(page.request)).probes
  await page.goto('/tree?view=sunburst')
  // With one probe the chart is drawn round it, so its ring is not a lone full circle.
  const top =
    probes.length === 1 ? `Overview of probe ${probes[0]!.name}` : 'Overview of the whole tree'
  await expect(chart(page)).toHaveAttribute('aria-label', top)
  await expect(page.getByTestId('sunburst-crumbs')).toContainText('All probes')

  await clickArc(page, arc(page, groupKey), 'double')
  await expect(chart(page)).toHaveAttribute('aria-label', `Overview of group ${NAMES.group}`)
  await expect(page.getByTestId('sunburst-crumbs')).toContainText(NAMES.group)
  await expect(page).toHaveURL(new RegExp(`zoom=group(:|%3A)${groupKey.slice(6)}`))
  // The middle zooms back out one level, to the probe the group is under.
  await page.getByRole('button', { name: /^Zoom out to / }).click()
  await expect(chart(page)).toHaveAttribute('aria-label', /^Overview of probe /)

  // Keyboard: Enter zooms and moves focus to the first arc inside; Escape comes back out and
  // puts focus on the branch that was open.
  await arc(page, groupKey).focus()
  await page.keyboard.press('ArrowUp')
  expect(await focusedArc(page)).toMatch(/^device:/)
  // The ring is drawn once the keyboard is in use, not for a mouse click.
  await expect(page.getByTestId('sunburst-focus')).toBeVisible()
  await page.keyboard.press('ArrowDown')
  expect(await focusedArc(page)).toBe(groupKey)
  await page.keyboard.press('Enter')
  await expect(chart(page)).toHaveAttribute('aria-label', `Overview of group ${NAMES.group}`)
  await expect.poll(() => focusedArc(page)).toMatch(/^device:/)
  await page.keyboard.press('Escape')
  await expect(chart(page)).toHaveAttribute('aria-label', /^Overview of probe /)
  await expect.poll(() => focusedArc(page)).toBe(groupKey)
})

test('a live change recolours the arc; acknowledge and pause from the chart', async ({ page }) => {
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  const sensorId = sensorKey.slice('sensor:'.length)
  await page.goto(`/tree?view=sunburst&zoom=${encodeURIComponent(deviceKey)}`)
  const a = arc(page, sensorKey)
  await expect(a).toHaveAttribute('data-state', 'up')
  await page.evaluate(() => ((window as unknown as { __stays: number }).__stays = 1))

  await stopWebTarget()
  // A refused connection is a failed poll: the arc turns to collection failure, live.
  await expect(a).toHaveAttribute('data-state', 'failure', { timeout: 30_000 })
  await expect
    .poll(async () => ((await statusOf(page, sensorId))?.open_incident_id as string) ?? '', {
      timeout: 30_000,
    })
    .not.toBe('')

  // The same menu as the list, opened with the right mouse button.
  await clickArc(page, a, 'right')
  await page.getByTestId('context-acknowledge').click()
  const ack = page.getByRole('dialog')
  await ack.getByLabel(/^Note/).fill('Looking at it from the overview')
  await ack.getByRole('button', { name: 'Acknowledge' }).click()
  await expect(
    page.getByRole('status').filter({ hasText: `Acknowledged ${NAMES.http}.` }),
  ).toBeVisible()
  await expect(a).toHaveAttribute('aria-label', /acknowledged/)

  // And with the keyboard's menu shortcut on the focused arc.
  await a.focus()
  await page.keyboard.press('Shift+F10')
  await page.getByTestId('context-pause').click()
  const pause = page.getByRole('dialog')
  await pause.getByLabel('15 minutes').check()
  await pause.getByLabel(/^Reason/).fill('Checked from the overview')
  await pause.getByRole('button', { name: 'Pause' }).click()
  await expect(a).toHaveAttribute('data-state', 'paused')
  expect(await page.evaluate(() => (window as unknown as { __stays?: number }).__stays)).toBe(1)

  // The list shows the same sensor acknowledged and paused.
  await clickArc(page, a)
  await page.getByTestId('view-list').click()
  const row = page.locator(`[data-key="${sensorKey}"]`)
  await expect(row.getByTestId('handling-acknowledged')).toBeVisible()
  await expect(row.getByTestId('handling-paused')).toBeVisible()

  await page.getByTestId('view-sunburst').click()
  await clickArc(page, arc(page, sensorKey), 'right')
  await page.getByTestId('context-resume').click()
  await expect(arc(page, sensorKey)).not.toHaveAttribute('data-state', 'paused')

  await startWebTarget()
  await expect(arc(page, sensorKey)).toHaveAttribute('data-state', 'up', { timeout: 30_000 })
})

for (const theme of ['dark', 'light'] as const) {
  test(`arcs carry state as pattern and text in the ${theme} theme`, async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.evaluate((t) => localStorage.setItem('probeward.theme', t), theme)
    await page.goto('/tree?view=sunburst')
    await expect(page.locator('html')).toHaveClass(theme === 'dark' ? /dark/ : /^((?!dark).)*$/)
    // A sensor's arc is never stacked, so it carries its own fill and edge.
    const a = arc(page, sensorKey)
    await expect(a).toHaveAttribute('fill', /^url\(#sb-fill-/)
    const probes = (await treeOf(page.request)).probes
    const hub = page.getByTestId('sunburst-hub')
    await expect(hub).toContainText(probes.length === 1 ? probes[0]!.name : 'All probes')
    await expect(page.getByTestId('legend-up')).toBeVisible()
    // The edge between arcs is the background in the dark theme and a darker line in the light
    // one, where the light status colours alone are too close to the page.
    const stroke = await a.evaluate((el) => getComputedStyle(el).stroke)
    const background = await page.evaluate(() => {
      const probe = document.createElement('div')
      probe.style.color = 'var(--background)'
      document.body.append(probe)
      const c = getComputedStyle(probe).color
      probe.remove()
      return c
    })
    if (theme === 'dark') expect(stroke).toBe(background)
    else expect(stroke).not.toBe(background)
  })
}

test('at phone width the chart takes the width and the details go below', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  // Left open on a wide screen; a phone starts with it collapsed all the same.
  await page.evaluate(() => localStorage.setItem('probeward.sidebar', 'open'))
  await page.goto('/tree?view=sunburst')
  await expect(arc(page, groupKey)).toBeVisible()
  const sidebar = page.getByRole('complementary', { name: 'Sidebar' })
  expect((await sidebar.boundingBox())!.width).toBeLessThan(60)
  const svg = (await chart(page).boundingBox())!
  const panel = (await page.getByTestId('sunburst-panel').boundingBox())!
  expect(svg.width).toBeGreaterThan(250)
  expect(svg.height).toBeGreaterThan(250)
  expect(panel.y).toBeGreaterThanOrEqual(svg.y + svg.height - 1)
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390)

  // It still opens, and gets out of the way again on the next page.
  await page.getByRole('button', { name: 'Expand the sidebar' }).click()
  // The width is animated, so wait for it to finish opening.
  await expect.poll(async () => (await sidebar.boundingBox())!.width).toBeGreaterThan(200)
  await sidebar.getByRole('link', { name: 'Alarms' }).click()
  await expect(page).toHaveURL(/\/alarms/)
  await expect.poll(async () => (await sidebar.boundingBox())!.width).toBeLessThan(60)
  expect(await page.evaluate(() => localStorage.getItem('probeward.sidebar'))).toBe('open')
})
