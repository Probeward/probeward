import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import type { Page } from '@playwright/test'
import { ADMIN_PASSWORD, ADMIN_USER, UI_DIR } from './harness'
import { expect, login, test } from './fixtures'
import { CSRF, treeOf } from './runtime'
import { setTheme, shoot } from './shots'

// Importing a MIB: read a file, pick a value and one row of a table by its name, review the
// sensors the server drafts, add them. The same flow runs in both themes and takes the pictures
// for docs/mib-import.md. The devices are made here, on documentation addresses nothing answers
// on, and go with their group at the end, so the later specs see the tree as they left it.
const OUT = join(UI_DIR, 'e2e', 'screenshots', 'docs')
const MIB = join(UI_DIR, 'e2e', 'fixtures', 'example-sensors.mib')
const GROUP = 'MIB import'

test.describe.configure({ mode: 'serial' })
test.use({ viewport: { width: 1440, height: 1000 } })

let groupId = ''

test.beforeAll(async ({ browser, baseURL }) => {
  mkdirSync(OUT, { recursive: true })
  const page = await browser.newPage({ baseURL })
  // Run on its own against a fresh server there is no administrator yet.
  await page.goto('/')
  await page.waitForURL(/\/(setup|login)$/)
  if (new URL(page.url()).pathname === '/setup') {
    await page.getByLabel('Username').fill(ADMIN_USER)
    await page.getByLabel(/^Password/).fill(ADMIN_PASSWORD)
    await page.getByLabel('Repeat the password').fill(ADMIN_PASSWORD)
    await page.getByRole('button', { name: 'Create administrator' }).click()
    await expect(page).toHaveURL(/\/discovery$/)
  } else {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
  }
  const probe = (await treeOf(page.request)).probes[0]!
  const g = await page.request.post('/api/v1/groups', {
    headers: CSRF,
    data: { parent: { type: 'probe', id: probe.id }, name: GROUP },
  })
  expect(g.ok()).toBe(true)
  groupId = ((await g.json()) as { id: string }).id
  await page.close()
})

test.afterAll(async ({ browser, baseURL }) => {
  const page = await browser.newPage({ baseURL })
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  const group = (await treeOf(page.request)).groups.find((g) => g.id === groupId)
  if (group) {
    const del = await page.request.delete(
      `/api/v1/nodes/group/${group.id}?version=${group.version}`,
      { headers: CSRF },
    )
    expect(del.ok()).toBe(true)
  }
  await page.close()
})

async function makeDevice(page: Page, name: string, address: string): Promise<string> {
  const d = await page.request.post('/api/v1/devices', {
    headers: CSRF,
    data: { parent: { type: 'group', id: groupId }, name, address },
  })
  expect(d.ok()).toBe(true)
  return ((await d.json()) as { id: string }).id
}

for (const theme of ['light', 'dark'] as const) {
  test(`imports a value and a table row from a MIB file in the ${theme} theme`, async ({
    page,
    problems,
  }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    const deviceName = theme === 'light' ? 'Core switch' : 'Edge switch'
    // Each theme's run makes its own sensor, so the tree item below finds only that one.
    const humidityName = theme === 'light' ? 'Room humidity' : 'Rack humidity'
    const deviceId = await makeDevice(
      page,
      deviceName,
      theme === 'light' ? '192.0.2.10' : '192.0.2.11',
    )
    await page.goto(`/devices/${deviceId}`)
    await setTheme(page, theme)
    await expect(page.getByTestId('node-title')).toHaveText(deviceName)

    await page.getByRole('button', { name: `Actions for ${deviceName}` }).click()
    await page.getByTestId('action-import_mib').click()
    const dialog = page.getByRole('dialog')
    await expect(dialog).toContainText(`Import from MIB to ${deviceName}`)

    // A text the reader cannot use is refused with the file and the line.
    await dialog.getByTestId('mib-file-input').setInputFiles({
      name: 'broken.mib',
      mimeType: 'text/plain',
      buffer: Buffer.from(
        'BROKEN-MIB DEFINITIONS ::= BEGIN\n\nbroken OBJECT IDENTIFIER ::= "never closed\n',
      ),
    })
    await expect(dialog.getByTestId('mib-files')).toContainText('broken.mib')
    await dialog.getByTestId('mib-read').click()
    await expect(dialog.getByTestId('mib-read-errors')).toContainText(/broken.mib.*not closed/)
    // The browser logs the refused request; the refusal is what this step is for.
    problems.list.length = 0
    await dialog.getByRole('button', { name: 'Remove broken.mib' }).click()

    // The real file.
    await dialog.getByTestId('mib-file-input').setInputFiles(MIB)
    await expect(dialog.getByTestId('mib-files')).toContainText('example-sensors.mib')
    await dialog.getByTestId('mib-read').click()

    const pick = dialog.getByTestId('mib-pick')
    await expect(pick).toBeVisible()
    await expect(dialog.getByTestId('mib-modules')).toContainText('EXAMPLE-SENSORS-MIB')

    // The search narrows both lists.
    await dialog.getByTestId('mib-search').fill('humidity')
    await expect(dialog.getByTestId('mib-scalar-exHumidity')).toBeVisible()
    await expect(dialog.getByTestId('mib-scalar-exTemperature')).toHaveCount(0)
    await expect(dialog.getByTestId('mib-table-exProbeTable')).toHaveCount(0)
    await dialog.getByTestId('mib-search').fill('')

    await dialog.getByTestId('mib-scalar-exHumidity').getByRole('checkbox').check()
    await dialog.getByTestId('mib-scalar-exRebootCount').getByRole('checkbox').check()
    await expect(dialog.getByTestId('mib-scalar-exRebootCount')).toContainText('raw counter')

    await dialog.getByTestId('mib-table-toggle-exProbeTable').click()
    await dialog.getByTestId('mib-col-exProbeTable-exProbeValue').check()
    await dialog.getByTestId('mib-col-exProbeTable-exProbeState').check()
    // The row is needed before the review.
    await expect(dialog.getByTestId('mib-review-button')).toBeDisabled()
    await dialog.getByTestId('mib-row-by-name-exProbeTable').check()
    await dialog.getByTestId('mib-row-name-exProbeTable').fill('Intake')
    await expect(dialog.getByTestId('mib-count')).toHaveText('3 selected')
    // A tall window shows the modules, the values and the open table together.
    await page.setViewportSize({ width: 1440, height: 1400 })
    await dialog.evaluate((d) => {
      for (const el of [d, ...d.querySelectorAll('*')]) el.scrollTop = 0
    })
    await shoot(page, join(OUT, `mib-import-pick-${theme}.png`))
    await page.setViewportSize({ width: 1440, height: 1000 })

    await dialog.getByTestId('mib-review-button').click()
    await expect(dialog.getByTestId('mib-review')).toBeVisible()
    await expect(dialog.locator('[data-testid="mib-drafts"] > li')).toHaveCount(3)
    await expect(dialog.getByTestId('mib-drafts')).toContainText('raw')
    await dialog.getByTestId('mib-draft-name-0').fill(humidityName)
    await shoot(page, join(OUT, `mib-import-review-${theme}.png`))

    await dialog.getByTestId('mib-add').click()
    await expect(dialog.getByTestId('mib-result')).toContainText('Created 3 sensors.')
    await expect(dialog.getByTestId('mib-done')).toBeVisible()
    await shoot(page, join(OUT, `mib-import-result-${theme}.png`))
    await dialog.getByTestId('mib-done').click()
    await expect(dialog).toBeHidden()

    // The sensors are in the tree, with the units the MIB gave.
    const sensors = (await treeOf(page.request)).sensors.filter((s) => s.device_id === deviceId)
    expect(sensors.map((s) => s.kind).sort()).toEqual([
      'snmp_custom_oid',
      'snmp_custom_oid',
      'snmp_custom_table',
    ])
    expect(sensors.map((s) => s.name)).toContain(humidityName)
    const humidity = sensors.find((s) => s.name === humidityName)!
    const detail = await (await page.request.get(`/api/v1/sensors/${humidity.id}`)).text()
    expect(detail).toContain('"unit":"%"')

    await page.goto('/tree?view=list')
    await page.getByRole('button', { name: `Expand ${deviceName}` }).click()
    await expect(page.getByRole('treeitem', { name: humidityName })).toBeVisible()
  })
}
