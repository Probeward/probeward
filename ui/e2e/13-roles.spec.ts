import { ADMIN_PASSWORD, ADMIN_USER } from './harness'
import { expect, login, test } from './fixtures'
import { CSRF, NAMES, sensorNamed } from './runtime'

// What a viewer and an operator may do, checked in the UI and, behind it, at the API.
// Builds on 10-onboarding.
test.describe.configure({ mode: 'serial' })

test.describe('roles', () => {
  test('an administrator adds an operator and a viewer', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto('/settings/users')
    for (const [username, display, role] of [
      [NAMES.operator, NAMES.operatorName, 'operator'],
      [NAMES.viewer, 'Victor Viewer', 'viewer'],
    ] as const) {
      await page.getByRole('button', { name: 'Add user' }).click()
      await page.getByLabel('Username').fill(username)
      await page.getByLabel('Display name').fill(display)
      await page.getByLabel(/^Initial password/).fill(NAMES.password)
      await page.getByLabel('Role', { exact: true }).selectOption(role)
      await page.getByRole('button', { name: 'Create user' }).click()
      await expect(page.getByText(`Created user ${username}.`)).toBeVisible()
    }
    await expect(page.getByTestId('users-table')).toContainText(NAMES.operator)
    await expect(page.getByTestId('users-table')).toContainText(NAMES.viewer)
  })

  test('a viewer can look but not act', async ({ page }) => {
    await login(page, NAMES.viewer, NAMES.password)
    const sensor = await sensorNamed(page.request, NAMES.http)
    await page.goto(`/sensors/${sensor.id}`)
    await expect(page.getByTestId('status-block')).toContainText('Up')
    // No controls are offered.
    await expect(page.getByRole('button', { name: `Actions for ${NAMES.http}` })).toHaveCount(0)
    await page.getByTestId('tab-settings').click()
    await expect(page.getByTestId('forget-state')).toHaveCount(0)
    await expect(page.getByRole('button', { name: 'Save sensor' })).toHaveCount(0)
    // Administration is out of reach, in the menu and by address.
    await page.goto('/settings/destinations')
    await expect(
      page.getByText('Only administrators can change notification destinations.'),
    ).toBeVisible()
    await expect(page.getByTestId('add-destination')).toHaveCount(0)
    await expect(page.getByRole('link', { name: 'Users' })).toHaveCount(0)
    await page.goto('/settings/audit')
    await expect(page).toHaveURL(/\/tree(\?view=\w+)?$/)
    await page.goto('/discovery')
    await expect(page.getByTestId('start-discovery')).toHaveCount(0)

    // And the API agrees, whatever the UI shows.
    for (const [path, method] of [
      [`/api/v1/sensors/${sensor.id}/scan-now`, 'post'],
      [`/api/v1/sensors/${sensor.id}/simulate-error`, 'post'],
      [`/api/v1/sensors/${sensor.id}/state`, 'delete'],
    ] as const) {
      const r = await page.request[method](path, { headers: CSRF })
      expect(r.status(), path).toBe(403)
    }
  })

  test('an operator controls sensors but does not administer', async ({ page }) => {
    await login(page, NAMES.operator, NAMES.password)
    const sensor = await sensorNamed(page.request, NAMES.http)
    await page.goto(`/sensors/${sensor.id}`)
    await page.getByRole('button', { name: `Actions for ${NAMES.http}` }).click()
    await page.getByTestId('action-scan_now').click()
    await expect(
      page.getByRole('status').filter({ hasText: `Scan requested for ${NAMES.http}.` }),
    ).toBeVisible()
    await page.getByTestId('tab-settings').click()
    await expect(page.getByTestId('forget-state')).toBeVisible()

    await page.goto('/settings/destinations')
    await expect(page.getByTestId('add-destination')).toHaveCount(0)
    await page.goto('/settings/users')
    await expect(page).toHaveURL(/\/tree(\?view=\w+)?$/)
    const r = await page.request.post('/api/v1/users', {
      headers: CSRF,
      data: { username: 'mallory', password: NAMES.password, role: 'admin' },
    })
    expect(r.status()).toBe(403)

    // The audit log, read by the administrator, names the operator.
    await page.context().clearCookies()
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto('/settings/audit')
    const row = page
      .getByTestId('audit-row')
      .filter({ hasText: 'sensor.scan_now' })
      .filter({ hasText: NAMES.operator })
    await expect(row.first()).toBeVisible()
  })
})
