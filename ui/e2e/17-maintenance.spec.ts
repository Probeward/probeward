import { ADMIN_PASSWORD, ADMIN_USER } from './harness'
import { expect, login, test } from './fixtures'
import { NAMES, treeOf } from './runtime'

// A schedule is created and attached to the device, then a one-off maintenance window is
// scheduled from the device page, and the handling of its sensors follows each step without a
// reload. Builds on 10-onboarding; everything is undone at the end so later specs see the
// device as they left it.

const SCHEDULE = 'Closed this week'

function utcDate(offsetDays: number): string {
  return new Date(Date.now() + offsetDays * 86_400_000).toISOString().slice(0, 10)
}

test('a schedule and a maintenance window change handling live', async ({ page }) => {
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  const device = (await treeOf(page.request)).devices.find((d) => d.name === NAMES.device)!

  // The schedule is open all day, every day, except today and tomorrow (in UTC), so it is
  // closed now whatever time the run starts.
  await page.goto('/settings/schedules')
  await page.getByTestId('add-schedule').click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('Name').fill(SCHEDULE)
  await dialog.getByTestId('schedule-zone').fill('UTC')
  for (const d of ['Sat', 'Sun']) await dialog.getByLabel(d, { exact: true }).check()
  await dialog.getByLabel('Start of range 1').fill('00:00')
  await dialog.getByLabel('End of range 1').fill('24:00')
  await dialog.getByLabel('Closed on').fill(`${utcDate(0)}\n${utcDate(1)}`)
  await dialog.getByRole('button', { name: 'Add schedule' }).click()
  const row = page.getByTestId('schedule-row').filter({ hasText: SCHEDULE })
  await expect(row).toContainText('closed')
  await expect(row).toContainText('Every day 00:00-24:00 (UTC), closed on 2 exception dates')
  await expect(row).toContainText('Not used yet')

  // Attached as the device's monitoring schedule, its sensors are no longer polled.
  await page.goto(`/devices/${device.id}`)
  const sensors = page.getByTestId('sensor-row')
  await expect(sensors.first()).toBeVisible()
  const setting = page.getByTestId('setting-monitoring_schedule')
  await expect(setting.getByTestId('effective-value')).toHaveText('always monitored')
  await setting.getByTestId('override-monitoring_schedule').click()
  await setting.getByTestId('monitoring-schedule-select').selectOption({ label: SCHEDULE })
  await setting.getByTestId('save-override').click()
  await expect(setting.getByTestId('source')).toHaveText('set here')
  await expect(sensors.first().getByTestId('handling-outside_schedule')).toBeVisible()
  await expect(sensors.first().getByTestId('handling-outside_schedule')).toContainText(SCHEDULE)

  // Back to inheriting: always monitored again.
  await setting.getByTestId('reset-monitoring_schedule').click()
  await expect(setting.getByTestId('effective-value')).toHaveText('always monitored')
  await expect(sensors.first().getByTestId('handling-outside_schedule')).toHaveCount(0)

  // A one-off window from the device page, starting now.
  const card = page.getByTestId('node-maintenance')
  await card.getByTestId('node-add-maintenance').click()
  const mw = page.getByRole('dialog')
  await mw.getByLabel('Name').fill('Switch firmware')
  await mw.getByLabel(/^Reason/).fill('Vendor advisory')
  await mw.getByTestId('save-maintenance').click()
  await expect(page.getByRole('status').filter({ hasText: 'Scheduled maintenance' })).toBeVisible()
  await expect(card.getByTestId('maintenance-active')).toBeVisible()
  for (const r of await sensors.all()) {
    await expect(r.getByTestId('handling-maintenance')).toContainText('Switch firmware')
  }

  // The tree marks the device, and the Maintenance view lists the window in force.
  await page.goto('/tree?view=list')
  const deviceRow = page.getByRole('treeitem', { name: NAMES.device, exact: true })
  await expect(deviceRow.getByTestId('handling-maintenance')).toBeVisible()
  await page.goto('/maintenance')
  const now = page.getByTestId('maintenance-now')
  await expect(now.getByTestId('maintenance-row')).toContainText('Switch firmware')
  await expect(now.getByTestId('maintenance-row')).toContainText('Vendor advisory')
  await expect(now.getByTestId('maintenance-row')).toContainText(`device ${NAMES.device}`)

  // Ended early from the device page, the sensors leave maintenance at once.
  await page.goto(`/devices/${device.id}`)
  await card.getByTestId('maintenance-end').click()
  await expect(page.getByRole('status').filter({ hasText: 'Ended Switch firmware' })).toBeVisible()
  await expect(sensors.first().getByTestId('handling-maintenance')).toHaveCount(0)
  await expect(card.getByTestId('maintenance-active')).toHaveCount(0)

  // Each step is in the audit log.
  await page.goto('/settings/audit')
  const table = page.getByTestId('audit-table')
  for (const action of [
    'schedule.create',
    'maintenance_window.create',
    'maintenance_window.end_early',
  ]) {
    await expect(table.getByTestId('audit-row').filter({ hasText: action }).first()).toBeVisible()
  }
})
