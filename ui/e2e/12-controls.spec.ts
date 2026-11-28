import { ADMIN_PASSWORD, ADMIN_USER, readState } from './harness'
import { expect, login, test } from './fixtures'
import { events, payloadSchema, treeOf, validate } from './runtime'

// The instant controls an operator reaches for, each confirmed in the UI and then found in the
// audit log under the user who used it. Builds on 10-onboarding.
const hookName = () => `oncall-${readState().runId}`

test('scan now, pause and resume, simulate and clear, forget state: all audited', async ({
  page,
}) => {
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  const s = readState()
  const sensor = (await treeOf(page.request)).sensors.find(
    (x) => x.kind === 'tcp_port' && x.name.includes(String(s.tcpTargetPort)),
  )!
  await page.goto(`/sensors/${sensor.id}`)
  await expect(page.getByTestId('node-title')).toHaveText(sensor.name)
  const block = page.getByTestId('status-block')
  await expect(block).toContainText('Up')
  const menu = page.getByRole('button', { name: `Actions for ${sensor.name}` })
  const toast = (text: string) => page.getByRole('status').filter({ hasText: text })

  await menu.click()
  await page.getByTestId('action-scan_now').click()
  await expect(toast(`Scan requested for ${sensor.name}.`)).toBeVisible()

  await menu.click()
  await page.getByTestId('action-pause').click()
  const pause = page.getByRole('dialog')
  await pause.getByLabel('15 minutes').check()
  await pause.getByLabel(/^Reason/).fill('Patching the cache')
  await pause.getByRole('button', { name: 'Pause' }).click()
  await expect(block).toContainText('Paused')
  await menu.click()
  await page.getByTestId('action-resume').click()
  await expect(toast(`Resumed ${sensor.name}.`)).toBeVisible()
  await expect(block).not.toContainText('Paused')

  const simulatedBefore = (await events(hookName(), 'simulated')).length
  await menu.click()
  await page.getByTestId('action-simulate').click()
  await expect(toast(`Simulating an error on ${sensor.name}.`)).toBeVisible()
  await expect(block).toContainText('SIMULATED')
  // A simulated incident pages as SIMULATED, never as a real one.
  await expect
    .poll(async () => (await events(hookName(), 'simulated')).length)
    .toBeGreaterThan(simulatedBefore)
  const sim = (await events(hookName(), 'simulated')).at(-1)!
  expect(validate(sim, payloadSchema())).toEqual([])
  expect(sim.simulated).toBe(true)
  expect(String(sim.summary)).toMatch(/^SIMULATED/)
  await page.goto('/alarms')
  const simRow = page.getByTestId('incident-row').filter({ hasText: sensor.name })
  await expect(simRow).toContainText('SIMULATED')

  await page.goto(`/sensors/${sensor.id}`)
  await menu.click()
  await page.getByTestId('action-clear_simulation').click()
  await expect(toast(`Cleared the simulated error on ${sensor.name}.`)).toBeVisible()
  await expect(block).not.toContainText('SIMULATED')

  await page.getByTestId('tab-settings').click()
  await page.getByTestId('forget-state').click()
  const confirm = page.getByRole('dialog')
  await expect(confirm).toContainText(sensor.name)
  await confirm.getByRole('button', { name: 'Forget stored state' }).click()
  await expect(page.getByRole('status').filter({ hasText: /stored state/i })).toBeVisible()

  // Every one of them is in the audit log, under the user who did it.
  await page.goto('/settings/audit')
  const table = page.getByTestId('audit-table')
  for (const action of [
    'sensor.scan_now',
    'sensor.pause',
    'sensor.resume',
    'sensor.simulate_error',
    'sensor.clear_simulation',
    'sensor.clear_state',
  ]) {
    const row = table.getByTestId('audit-row').filter({ hasText: action }).first()
    await expect(row, action).toBeVisible()
    await expect(row).toContainText(ADMIN_USER)
  }
})
