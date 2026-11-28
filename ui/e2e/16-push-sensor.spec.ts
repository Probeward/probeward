import { ADMIN_PASSWORD, ADMIN_USER, readState } from './harness'
import { expect, login, test } from './fixtures'
import { NAMES } from './runtime'

test.describe.configure({ mode: 'serial' })

// An HTTP push sensor, from creating it in the UI to a job reporting in. Builds on
// 10-onboarding (the device 127.0.0.1 exists).

let pushUrl = ''
const base = () => readState().servers.runtime.baseURL

/** The URL is built from the configured public URL; the test server listens elsewhere. */
const local = (url: string) => `${base()}${new URL(url).pathname}`

async function report(url: string, body: unknown): Promise<Response> {
  return fetch(local(url), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
}

test('creating a push sensor shows the URL and the commands once', async ({ page }) => {
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  await page.goto('/tree?view=list')
  await page.getByRole('button', { name: `Actions for ${NAMES.device}` }).click()
  await page.getByTestId('action-add_sensor').click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('Kind').selectOption({ label: 'HTTP push' })
  await dialog.getByLabel('Name').fill('Nightly export')
  await dialog.getByRole('button', { name: 'Add sensor' }).click()

  const panel = dialog.getByTestId('push-url-panel')
  await expect(panel).toBeVisible()
  await expect(panel.getByTestId('push-url-once')).toContainText('only time')
  pushUrl = await panel.getByTestId('push-url').inputValue()
  expect(pushUrl).toMatch(/\/api\/v1\/push\/pwp_[A-Za-z0-9_-]{43}$/)
  for (const id of ['curl-json', 'curl-get', 'powershell']) {
    await expect(panel.getByTestId(`example-${id}`)).toContainText(pushUrl)
  }
  await expect(panel.getByTestId('example-powershell')).toContainText('Invoke-RestMethod')
  await dialog.getByTestId('push-done').click()

  // The sensor's page opens. It shows the URL without the token, and never the token.
  await expect(page).toHaveURL(/\/sensors\//)
  await expect(page.getByTestId('node-title')).toHaveText('Nightly export')
  const card = page.getByTestId('push-card')
  await expect(card.getByTestId('push-url-template')).toContainText('/api/v1/push/<token>')
  await expect(page.locator('body')).not.toContainText(pushUrl.split('/').pop()!)
  await expect(card.getByTestId('push-last')).toContainText('none yet')
  // A push sensor is never polled: there is no scan now for it.
  await page.getByRole('button', { name: 'Actions for Nightly export' }).click()
  await expect(page.getByTestId('action-scan_now')).toHaveCount(0)
  await expect(page.getByTestId('action-pause')).toBeVisible()
  await page.keyboard.press('Escape')
})

test('a job reports in and the sensor shows it: values, health and the last report', async ({
  page,
}) => {
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  const tree = (await (await page.request.get('/api/v1/tree')).json()) as {
    sensors: { id: string; name: string }[]
  }
  const sensor = tree.sensors.find((s) => s.name === 'Nightly export')!
  await page.goto(`/sensors/${sensor.id}`)

  const ok = await report(pushUrl, {
    status: 'ok',
    message: 'exported 120 rows',
    values: { rows: 120, duration_s: 3.5 },
  })
  expect(ok.status).toBe(200)
  const block = page.getByTestId('status-block')
  await expect(block).toContainText('Up')
  await expect(block).toContainText('exported 120 rows')
  await expect(block).toContainText('Fresh')
  // The values arrived as channels with the names the job used.
  await page.reload()
  await expect(page.getByText('duration_s').first()).toBeVisible()
  await expect(page.getByText('rows').first()).toBeVisible()
  await expect(page.getByTestId('push-last')).toContainText('ago')

  // The cron form: a GET with query parameters.
  const get = await fetch(`${local(pushUrl)}?status=warning&message=slow&rows=50`)
  expect(get.status).toBe(200)
  await expect(block).toContainText('Warning')

  // A failure is shown as Down.
  const bad = await report(pushUrl, { status: 'down', message: 'export failed' })
  expect(bad.status).toBe(200)
  await expect(block).toContainText('Down')
  // And a malformed report is refused with the field named.
  const mistaken = await report(pushUrl, { status: 'fine' })
  expect(mistaken.status).toBe(400)
  expect(JSON.stringify(await mistaken.json())).toContain('status')

  // The result is in the history too. History is written in batches about once a second, a
  // little after the status changes, so wait for the batch rather than reading once.
  await expect
    .poll(async () => {
      const scans = (await (
        await page.request.get(`/api/v1/sensors/${sensor.id}/scans/latest?n=5`)
      ).json()) as { health: string | null }[]
      return scans.length >= 3 ? scans[0]!.health : `only ${scans.length} scans`
    })
    .toBe('down')
})

test('values a sender names and gives a unit show with both, on the sensor page and in the tree', async ({
  page,
}) => {
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  const tree = (await (await page.request.get('/api/v1/tree')).json()) as {
    sensors: { id: string; name: string }[]
  }
  const sensor = tree.sensors.find((s) => s.name === 'Nightly export')!
  await page.goto(`/sensors/${sensor.id}`)

  const sent = await report(pushUrl, {
    status: 'ok',
    message: 'exported',
    values: {
      export_secs: { value: 95, name: 'Export time', unit: 'seconds' },
      rows: { value: 120, name: '<b>Rows</b> exported', unit: 'rows' },
    },
  })
  expect(sent.status).toBe(200)

  // The channel table: the name as text (never markup), the key beneath it, the value with its
  // unit. The page learns the names without a reload.
  const channel = page.getByTestId('channel-export_secs')
  await expect(channel).toContainText('Export time')
  await expect(channel).toContainText('export_secs')
  await expect(channel).toContainText('1 m 35 s')
  const rows = page.getByTestId('channel-rows')
  await expect(rows).toContainText('<b>Rows</b> exported')
  await expect(rows).toContainText('120 rows')
  await expect(page.locator('[data-testid="channels"] b')).toHaveCount(0)

  // The limits editor is offered for a channel the sensor only knows from its reports.
  await page.getByTestId('edit-limits-export_secs').click()
  await expect(page.getByText('Warning above (s)')).toBeVisible()
  await page.keyboard.press('Escape')

  // The tree row's value summary uses the same names and units.
  await page.goto('/tree?view=list')
  // The device is collapsed on a first visit.
  await page.getByRole('button', { name: `Expand ${NAMES.device}` }).click()
  const row = page.getByTestId('row-sensor').filter({ hasText: 'Nightly export' })
  await expect(row).toContainText('1 m 35 s')
})

test('rotating the token replaces the URL at once, in both themes', async ({ page }) => {
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  const tree = (await (await page.request.get('/api/v1/tree')).json()) as {
    sensors: { id: string; name: string }[]
  }
  const sensor = tree.sensors.find((s) => s.name === 'Nightly export')!
  await page.goto(`/sensors/${sensor.id}`)
  const card = page.getByTestId('push-card')
  await expect(card.getByTestId('push-issue')).toHaveText('Rotate token')
  await card.getByTestId('push-issue').click()
  const confirm = page.getByRole('dialog')
  await expect(confirm).toContainText('stops working at once')
  await confirm.getByRole('button', { name: 'Rotate token' }).click()
  const shown = page.getByRole('dialog').getByTestId('push-url-panel')
  await expect(shown).toBeVisible()
  await expect(shown.getByTestId('push-url-once')).toContainText('previous URL no longer works')
  const next = await shown.getByTestId('push-url').inputValue()
  expect(next).not.toBe(pushUrl)

  // Both themes show the same panel.
  const html = page.locator('html')
  const dark = await html.evaluate((e) => e.classList.contains('dark'))
  await expect(shown).toBeVisible()
  await page.keyboard.press('Escape')
  await page
    .getByRole('button', { name: dark ? 'Switch to the light theme' : 'Switch to the dark theme' })
    .click()
  await expect(card).toBeVisible()
  await page
    .getByRole('button', { name: dark ? 'Switch to the dark theme' : 'Switch to the light theme' })
    .click()

  const old = await report(pushUrl, { status: 'ok' })
  expect(old.status).toBe(404)
  const fresh = await report(next, { status: 'ok' })
  expect(fresh.status).toBe(200)
  // The 404 is the answer of any unknown path.
  const nowhere = await fetch(`${base()}/api/v1/nowhere`)
  expect(await old.json()).toEqual(await nowhere.json())

  await page.goto('/settings/audit')
  const table = page.getByTestId('audit-table')
  await expect(table).toContainText('sensor.push_token_issue')
  await expect(table).toContainText('sensor.push_token_rotate')
  await expect(table).not.toContainText(next.split('/').pop()!)
})
