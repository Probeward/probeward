import { ADMIN_PASSWORD, ADMIN_USER } from './harness'
import { expect, login, test } from './fixtures'

test.describe.configure({ mode: 'serial' })

// A Windows probe is paired from the same page as a Linux one, and only a device under a probe
// that can be on Windows is offered native WMI.
test.describe('a Windows probe and native WMI', () => {
  test.beforeEach(async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
  })

  test('the pairing dialog gives the installer command, and the platform is shown', async ({
    page,
  }) => {
    await page.goto('/settings/probes')
    await page.getByRole('button', { name: 'Add probe' }).click()
    await page.getByLabel(/^Name/).fill('Branch Windows')
    await page.getByRole('button', { name: 'Create and get a pairing token' }).click()
    const dialog = page.getByRole('dialog')
    await expect(dialog.getByTestId('linux-install-command')).toContainText(
      /install-probe\.sh[\s\S]*--core \S+:8443 --token PWP1-/,
    )
    await expect(dialog.getByTestId('windows-command')).toContainText('msiexec /i')
    await expect(dialog.getByTestId('windows-command')).toContainText(/TOKEN=PWP1-/)
    await dialog.getByRole('button', { name: 'Done' }).click()
    const row = page.getByTestId('probes-table').getByRole('row', { name: /Branch Windows/ })
    await expect(row.getByTestId('probe-platform')).toHaveText('Not known until it connects')
  })

  test('the transport is offered under that probe and not under the local one', async ({
    page,
  }) => {
    await page.goto('/tree?view=list')
    await page.getByRole('button', { name: 'Actions for Servers' }).click()
    await page.getByTestId('action-add_device').click()
    await expect(page.getByRole('dialog').getByLabel('Address')).toBeVisible()
    await expect(page.getByRole('dialog').getByLabel('Windows sensors connect by')).toHaveCount(0)
    await page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click()

    await page.getByRole('button', { name: 'Actions for Branch Windows' }).click()
    await page.getByTestId('action-add_device').click()
    const dialog = page.getByRole('dialog')
    await dialog.getByLabel(/^Name/).fill('win-01')
    await dialog.getByLabel('Address').fill('192.0.2.40')
    await dialog.getByLabel('Windows sensors connect by').selectOption('wmi')
    await dialog.getByRole('button', { name: 'Add device' }).click()
    await expect(page.getByRole('treeitem', { name: /win-01/ })).toBeVisible()

    await page.getByRole('button', { name: 'Actions for win-01' }).click()
    await page.getByTestId('action-open').click()
    await page.getByTestId('edit-node').click()
    await expect(page.getByRole('dialog').getByLabel('Windows sensors connect by')).toHaveValue(
      'wmi',
    )
  })
})
