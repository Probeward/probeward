import { readFileSync } from 'node:fs'
import type { Locator, Page } from '@playwright/test'
import { ADMIN_PASSWORD, ADMIN_USER } from './harness'
import { expect, login, test } from './fixtures'
import { CSRF, NAMES, treeOf } from './runtime'

// The configuration as files: export from a node's menu and from Settings, then import with
// the plan shown first, a rename that keeps the sensor's history, and a prune that says what
// it will delete. Builds on 10-onboarding (the administrator and the group it made).
test.describe.configure({ mode: 'serial' })

const SCRATCH = 'Scratch files'

/** Apply is asked twice: the button under the plan, then a yes to the question. */
async function applyPlan(page: Page, dialog: Locator): Promise<void> {
  await dialog.getByTestId('import-apply').click()
  const ask = page.getByRole('dialog', { name: 'Apply this plan?' })
  await expect(ask).toBeVisible()
  await ask.getByRole('button', { name: 'Apply' }).click()
}

async function download(
  page: import('@playwright/test').Page,
): Promise<{ name: string; text: string }> {
  const [d] = await Promise.all([
    page.waitForEvent('download'),
    page.getByTestId('export-download').click(),
  ])
  const path = await d.path()
  return { name: d.suggestedFilename(), text: readFileSync(path, 'latin1') }
}

test('a group is exported as one file or as a directory archive', async ({ page }) => {
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  await page.goto('/tree?view=list')
  const row = page.getByRole('treeitem', { name: NAMES.group, exact: true })
  await row.getByTestId('row-actions').click()
  await page.getByTestId('action-export').click()
  await expect(page.getByRole('dialog')).toContainText(`Export ${NAMES.group}`)
  await page.getByTestId('layout-single').check()
  const single = await download(page)
  expect(single.name).toBe('probeward-group.yaml')
  expect(single.text).toContain('format: probeward-config')
  expect(single.text).toContain(`name: ${NAMES.group}`)
  // No secret: the group uses a webhook through a destination, never a URL or a key.
  expect(single.text).not.toContain(NAMES.signingKey)
  expect(single.text).not.toContain('http://127.0.0.1')

  await row.getByTestId('row-actions').click()
  await page.getByTestId('action-export').click()
  const archive = await download(page)
  expect(archive.name).toBe('probeward-group.tar')
  expect(archive.text).toContain('probeward.yaml')
  expect(archive.text).toContain('group.yaml')
  expect(archive.text).toContain('.device.yaml')
})

test('the whole tree can be exported from Settings', async ({ page }) => {
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  await page.goto('/settings/files')
  await page.getByTestId('export-tree').click()
  await page.getByTestId('layout-single').check()
  const f = await download(page)
  expect(f.name).toBe('probeward-tree.yaml')
  expect(f.text).toContain('kind: tree')
  expect(f.text).not.toContain(NAMES.signingKey)
})

test('an import shows its plan, then applies it; a rename keeps the sensors', async ({ page }) => {
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  const before = await treeOf(page.request)
  const sensors = before.sensors.map((s) => s.id).sort()
  const exported = await page.request.get(
    '/api/v1/config/export?scope=tree&layout=single&format=json',
  )
  expect(exported.ok()).toBe(true)
  const text = ((await exported.json()) as { files: Record<string, string> }).files[
    'probeward.yaml'
  ]!
  const renamed = text.replace(`name: ${NAMES.group}\n`, `name: ${NAMES.group} (renamed)\n`)
  expect(renamed).not.toBe(text)

  await page.goto('/settings/files')
  await page.getByTestId('import-tree').click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByTestId('import-apply')).toBeDisabled()
  await dialog
    .getByTestId('import-files')
    .setInputFiles({ name: 'probeward.yaml', mimeType: 'text/yaml', buffer: Buffer.from(renamed) })
  await expect(dialog.getByTestId('import-count')).toHaveText('1 file(s) chosen')
  await dialog.getByTestId('import-plan').click()

  // The plan is a diff: one rename, and nothing removed or created.
  await expect(dialog.getByTestId('import-summary')).toHaveText('1 renamed')
  const item = dialog.getByTestId('plan-item-renamed')
  await expect(item).toContainText(`${NAMES.group} (renamed)`)
  await expect(item).toContainText(`renamed from "${NAMES.group}"`)
  await expect(dialog.getByTestId('plan-item-removed')).toHaveCount(0)
  await expect(dialog.getByTestId('plan-item-created')).toHaveCount(0)
  // Nothing has changed yet.
  expect((await treeOf(page.request)).groups.map((g) => g.name)).toContain(NAMES.group)

  await applyPlan(page, dialog)
  await expect(page.getByText('Imported the files.')).toBeVisible()
  const after = await treeOf(page.request)
  expect(after.groups.map((g) => g.name)).toContain(`${NAMES.group} (renamed)`)
  // The same sensors, not new ones: their history stays with them.
  expect(after.sensors.map((s) => s.id).sort()).toEqual(sensors)

  // Put the name back the same way: the plan is one rename again.
  await page.getByTestId('import-tree').click()
  const again = page.getByRole('dialog')
  await again
    .getByTestId('import-files')
    .setInputFiles({ name: 'probeward.yaml', mimeType: 'text/yaml', buffer: Buffer.from(text) })
  await again.getByTestId('import-plan').click()
  await expect(again.getByTestId('plan-item-renamed')).toContainText(`${NAMES.group} (renamed)`)
  await applyPlan(page, again)
  await expect(page.getByText('Imported the files.').first()).toBeVisible()
  // The first toast may still be showing, so wait for the tree itself.
  await expect
    .poll(async () => (await treeOf(page.request)).groups.map((g) => g.name))
    .toContain(NAMES.group)
})

test('files with a mistake are not applied, and the problem has a line', async ({ page }) => {
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  await page.goto('/settings/files')
  await page.getByTestId('import-tree').click()
  const dialog = page.getByRole('dialog')
  const bad = [
    'format: probeward-config',
    'format_version: 1',
    'layout: single',
    'scope:',
    '  kind: tree',
    'sites:',
    '  - local: true',
    '    name: Local probe',
    '    surprise: 1',
    '',
  ].join('\n')
  await dialog
    .getByTestId('import-files')
    .setInputFiles({ name: 'probeward.yaml', mimeType: 'text/yaml', buffer: Buffer.from(bad) })
  await dialog.getByTestId('import-plan').click()
  const problems = dialog.getByTestId('import-problems')
  await expect(problems).toContainText('probeward.yaml:9')
  await expect(problems).toContainText('surprise')
  await expect(dialog.getByTestId('import-apply')).toBeDisabled()
})

test('prune says what history it deletes and waits for a yes', async ({ page }) => {
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  // A group with one device and one sensor, made for this test.
  const probe = (await treeOf(page.request)).probes[0]!
  const g = await page.request.post('/api/v1/groups', {
    headers: CSRF,
    data: { parent: { type: 'probe', id: probe.id }, name: SCRATCH },
  })
  expect(g.ok()).toBe(true)
  const group = (await g.json()) as { id: string }
  const d = await page.request.post('/api/v1/devices', {
    headers: CSRF,
    data: { parent: { type: 'group', id: group.id }, name: 'scratch-host', address: '192.0.2.99' },
  })
  const device = (await d.json()) as { id: string }
  const s = await page.request.post('/api/v1/sensors', {
    headers: CSRF,
    data: { device_id: device.id, kind: 'tcp_port', name: 'Scratch port', params: { port: 9 } },
  })
  expect(s.ok()).toBe(true)

  const exported = await page.request.get(
    `/api/v1/config/export?scope=group&id=${group.id}&layout=single&format=json`,
  )
  const text = ((await exported.json()) as { files: Record<string, string> }).files[
    'probeward.yaml'
  ]!
  // The same group without its sensor: the sensor block is the last thing in the file.
  const without = text.slice(0, text.indexOf('        sensors:'))
  expect(without).toContain('scratch-host')
  expect(without).not.toContain('Scratch port')

  await page.goto('/settings/files')
  await page.getByTestId('import-tree').click()
  const dialog = page.getByRole('dialog')
  await dialog.getByTestId('import-files').setInputFiles({
    name: 'probeward.yaml',
    mimeType: 'text/yaml',
    buffer: Buffer.from(without),
  })
  // Without prune the sensor is only counted.
  await dialog.getByTestId('import-plan').click()
  await expect(dialog.getByTestId('import-summary')).toHaveText('Nothing to change')
  await expect(dialog.getByTestId('import-left-alone')).toContainText('1 sensor(s)')

  await dialog.getByLabel('Remove what the files do not mention').click()
  await dialog.getByTestId('import-plan').click()
  await expect(dialog.getByTestId('import-summary')).toHaveText('1 removed')
  await expect(dialog.getByTestId('plan-item-removed')).toContainText('Scratch port')
  await expect(dialog.getByTestId('import-history-loss')).toContainText(
    'The history of 1 sensor is deleted with them',
  )
  const apply = dialog.getByTestId('import-apply')
  await expect(apply).toBeDisabled()
  await dialog.getByTestId('import-understood').check()
  await expect(apply).toBeEnabled()
  await apply.click()
  await page
    .getByRole('dialog', { name: 'Apply this plan?' })
    .getByRole('button', { name: 'Apply' })
    .click()
  await expect(page.getByText('Imported the files.')).toBeVisible()
  const after = await treeOf(page.request)
  expect(after.sensors.map((x) => x.name)).not.toContain('Scratch port')
  expect(after.devices.map((x) => x.name)).toContain('scratch-host')

  // Tidy up so later specs see the tree as they left it.
  const now = after.groups.find((x) => x.name === SCRATCH)!
  const del = await page.request.delete(`/api/v1/nodes/group/${now.id}?version=${now.version}`, {
    headers: CSRF,
  })
  expect(del.ok()).toBe(true)
})

test('only administrators see the file actions', async ({ page }) => {
  // A fresh operator: earlier specs may have changed the others (two-factor, passwords).
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  const made = await page.request.post('/api/v1/users', {
    headers: CSRF,
    data: { username: 'filer', password: NAMES.password, role: 'operator' },
  })
  expect(made.ok()).toBe(true)
  await page.context().clearCookies()
  await login(page, 'filer', NAMES.password)
  await page.goto('/tree?view=list')
  const row = page.getByRole('treeitem', { name: NAMES.group, exact: true })
  await row.getByTestId('row-actions').click()
  await expect(page.getByTestId('action-pause')).toBeVisible()
  await expect(page.getByTestId('action-export')).toHaveCount(0)
  await page.keyboard.press('Escape')
  await page.goto('/settings/files')
  await expect(page).toHaveURL(/\/tree(\?view=\w+)?$/)
})
