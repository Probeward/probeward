import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import type { Page } from '@playwright/test'
import { demoAnswer, demoEstate } from '../src/lib/demoEstate.ts'
import { ADMIN_PASSWORD, ADMIN_USER, UI_DIR } from './harness'
import { expect, login, test } from './fixtures'
import { NAMES, sensorNamed, startWebTarget, statusOf, stopWebTarget, treeOf } from './runtime'

// Pictures of the main screens in both themes, taken from the real runtime after the scenarios
// before this one, with the web target stopped so there is an open incident to show. They are
// looked at by a person; the assertions only make sure the page is the right one and has
// settled. Nothing photographed holds a credential: the destinations and credentials pages
// are left out.
const OUT = join(UI_DIR, 'e2e', 'screenshots')

test.describe.configure({ mode: 'serial' })
test.use({ viewport: { width: 1440, height: 900 } })

let sensorId = ''
let incidentId = ''
let deviceId = ''
let deviceName = ''

test('the web target stops and an incident opens', async ({ page }) => {
  mkdirSync(OUT, { recursive: true })
  await stopWebTarget()
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  const sensor = await sensorNamed(page.request, NAMES.http)
  sensorId = sensor.id
  const device = (await treeOf(page.request)).devices.find((d) => d.id === sensor.device_id)!
  deviceId = device.id
  deviceName = device.name
  await expect
    .poll(async () => ((await statusOf(page, sensorId))?.open_incident_id as string) ?? '', {
      timeout: 30_000,
    })
    .not.toBe('')
  incidentId = (await statusOf(page, sensorId))!.open_incident_id as string
})

test.afterAll(async () => {
  await startWebTarget()
})

async function setTheme(page: Page, theme: 'dark' | 'light') {
  await page.evaluate((t) => localStorage.setItem('probeward.theme', t), theme)
  await page.reload()
  await expect(page.locator('html')).toHaveClass(theme === 'dark' ? /dark/ : /^((?!dark).)*$/)
}

async function shoot(page: Page, name: string) {
  // Charts and transitions finish before the picture, so it does not catch them half drawn.
  await page.evaluate(() => document.fonts.ready)
  await page.screenshot({ path: join(OUT, name), animations: 'disabled' })
}

for (const theme of ['dark', 'light'] as const) {
  test.describe(`screens in the ${theme} theme`, () => {
    test.use({ colorScheme: theme })

    test.beforeEach(async ({ page }) => {
      await login(page, ADMIN_USER, ADMIN_PASSWORD)
      await setTheme(page, theme)
    })

    test('tree', async ({ page }) => {
      await page.goto('/tree?view=list')
      await expect(page.getByTestId('live-indicator')).toHaveAttribute('data-state', 'live')
      await page.getByRole('button', { name: `Expand ${deviceName}` }).click()
      await expect(page.getByRole('treeitem', { name: NAMES.http })).toContainText(
        'Collection failure',
      )
      await shoot(page, `tree-${theme}.png`)
    })

    // The overview is photographed on the made-up estate the demo mode serves (pnpm dev:demo),
    // which is the size of a real small business, rather than on the handful of sensors the
    // scenarios leave behind. The live stream still comes from the runtime.
    test('sunburst on the demo estate', async ({ page }) => {
      const estate = demoEstate(new Date())
      await page.route('**/api/v1/**', async (route) => {
        const req = route.request()
        if (new URL(req.url()).pathname === '/api/v1/events') return route.fallback()
        const a = demoAnswer(estate, req.method(), req.url())
        await route.fulfill({
          status: a.status,
          contentType: 'application/json',
          body: a.body === null ? '' : JSON.stringify(a.body),
        })
      })
      const chart = page.getByTestId('sunburst')
      const pointAt = async (name: RegExp) => {
        const arc = chart.getByRole('treeitem', { name }).first()
        const [x, y] = (await arc.getAttribute('data-point'))!.split(',').map(Number)
        const box = (await chart.boundingBox())!
        return [box.x + x!, box.y + y!] as const
      }

      // The whole estate, pointing at the one port that is really down.
      await page.goto('/tree?view=sunburst')
      await expect(page.getByTestId('live-indicator')).toHaveAttribute('data-state', 'live')
      await expect(page.getByTestId('needs-attention')).toContainText('fw-ml-01')
      await page.mouse.move(...(await pointAt(/^Device fw-ml-01:/)))
      await expect(page.getByTestId('sunburst-card')).toContainText('fw-ml-01')
      await shoot(page, `sunburst-${theme}.png`)

      // Zoomed into the head office servers.
      await page.mouse.move(0, 0)
      await page.mouse.dblclick(...(await pointAt(/^Group Servers:/)))
      await expect(page.getByTestId('sunburst-crumbs')).toContainText('Servers')
      await expect(chart.getByRole('treeitem', { name: /^Device fs-01:/ })).toBeVisible()
      await page.mouse.move(0, 0)
      // The labels come back once the zoom has finished moving the arcs.
      await expect(chart).not.toHaveClass(/sb-moving/)
      await shoot(page, `sunburst-servers-${theme}.png`)

      // Problems only, from the top.
      await page.goto('/tree?view=sunburst')
      await page.getByTestId('problems-only').click()
      await expect(page.getByTestId('problems-only')).toHaveAttribute('aria-pressed', 'true')
      await expect(chart.getByRole('treeitem', { name: /^Device fs-01:/ })).toBeVisible()
      await expect(chart).not.toHaveClass(/sb-moving/)
      await shoot(page, `sunburst-problems-${theme}.png`)
    })

    test('device', async ({ page }) => {
      await page.goto(`/devices/${deviceId}`)
      await expect(page.getByTestId('node-title')).toHaveText(deviceName)
      await expect(page.getByText(NAMES.http).first()).toBeVisible()
      await shoot(page, `device-${theme}.png`)
    })

    test('sensor with an open incident', async ({ page }) => {
      await page.goto(`/sensors/${sensorId}`)
      await expect(page.getByTestId('status-block')).toContainText('Collection failure')
      await expect(page.getByRole('link', { name: 'Open incident' })).toBeVisible()
      await expect(page.getByTestId('chart').first().locator('canvas')).toBeVisible()
      await shoot(page, `sensor-${theme}.png`)
    })

    test('alarms', async ({ page }) => {
      await page.goto('/alarms')
      await expect(
        page
          .getByTestId('open-incidents')
          .getByTestId('incident-row')
          .filter({ hasText: NAMES.http }),
      ).toBeVisible()
      await shoot(page, `alarms-${theme}.png`)
    })

    test('incident detail', async ({ page }) => {
      await page.goto(`/alarms/${incidentId}`)
      await expect(page.getByTestId('incident-title')).toContainText(NAMES.http)
      await expect(page.getByTestId('deliveries-section')).toContainText(NAMES.webhook)
      await shoot(page, `incident-${theme}.png`)
    })

    test('discovery result', async ({ page }) => {
      await page.goto('/discovery')
      await page.getByTestId('jobs').getByRole('link').first().click()
      await expect(page.getByTestId('result-row').filter({ hasText: '127.0.0.1' })).toBeVisible()
      await shoot(page, `discovery-${theme}.png`)
    })

    test('system panel', async ({ page }) => {
      await page.goto('/settings/system')
      await expect(page.getByTestId('engine')).toBeVisible()
      await expect(page.getByTestId('delivery')).toBeVisible()
      await shoot(page, `system-${theme}.png`)
    })
  })
}
