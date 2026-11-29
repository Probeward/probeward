import { ADMIN_PASSWORD, ADMIN_USER } from './harness'
import { expect, login, test } from './fixtures'

test.describe.configure({ mode: 'serial' })

test.describe('building the tree through the UI', () => {
  test.beforeEach(async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto('/tree?view=list')
  })

  test('create a group, a device and a sensor, and see them in the tree', async ({ page }) => {
    await page.getByRole('button', { name: 'Add group' }).click()
    await page.getByRole('dialog').getByLabel(/^Name/).fill('Servers')
    await page.getByRole('dialog').getByRole('button', { name: 'Add group' }).click()
    await expect(page.getByRole('treeitem', { name: 'Servers' })).toBeVisible()

    await page.getByRole('button', { name: 'Actions for Servers' }).click()
    await page.getByTestId('action-add_device').click()
    await page.getByRole('dialog').getByLabel(/^Name/).fill('web-01')
    await page.getByRole('dialog').getByLabel('Address').fill('192.0.2.10')
    await page.getByRole('dialog').getByRole('button', { name: 'Add device' }).click()
    await expect(page.getByRole('treeitem', { name: /web-01/ })).toBeVisible()
    await expect(page.getByRole('treeitem', { name: /web-01/ })).toContainText('192.0.2.10')

    await page.getByRole('button', { name: 'Actions for web-01' }).click()
    await page.getByTestId('action-add_sensor').click()
    await expect(page.getByRole('dialog')).toContainText('Add sensor to web-01')
    await page.getByRole('dialog').getByRole('button', { name: 'Add sensor' }).click()
    // A new sensor opens on its own page.
    await expect(page).toHaveURL(/\/sensors\//)
    await expect(page.getByTestId('node-title')).toHaveText('Ping')

    await page.goto('/tree?view=list')
    await page.getByRole('button', { name: 'Expand web-01' }).click()
    const ping = page.getByRole('treeitem', { name: 'Ping' })
    await expect(ping).toBeVisible()
    // Never polled: the three aspects say so in words.
    await expect(ping).toContainText('No reading')
  })

  test('a sensor with a required parameter asks for it and shows the problem next to the field', async ({
    page,
  }) => {
    await page
      .getByRole('button', { name: 'Expand web-01' })
      .click()
      .catch(() => undefined)
    await page.getByRole('button', { name: 'Actions for web-01' }).click()
    await page.getByTestId('action-add_sensor').click()
    await page.getByRole('dialog').getByLabel('Kind').selectOption({ label: 'TCP port' })
    await page.getByRole('dialog').getByRole('button', { name: 'Add sensor' }).click()
    await expect(page.getByRole('dialog').getByText('This field is required.')).toBeVisible()

    await page.getByRole('dialog').getByLabel('Port').fill('443')
    await page.getByRole('dialog').getByRole('button', { name: 'Add sensor' }).click()
    await expect(page).toHaveURL(/\/sensors\//)
    await expect(page.getByTestId('node-title')).toHaveText('TCP port')
  })

  test('the instant controls explain themselves when the runtime is not running', async ({
    page,
  }) => {
    await page
      .getByRole('button', { name: 'Expand web-01' })
      .click()
      .catch(() => undefined)
    await page.getByRole('button', { name: 'Actions for Ping' }).click()
    await page.getByTestId('action-scan_now').click()
    await expect(
      page
        .getByRole('alert')
        .filter({ hasText: /runtime/i })
        .first(),
    ).toBeVisible()
    // The shell says why as well.
    await expect(page.getByTestId('runtime-warning')).toBeVisible()
  })

  test('the context menu offers the same actions as the row menu', async ({ page }) => {
    await page
      .getByRole('button', { name: 'Expand web-01' })
      .click()
      .catch(() => undefined)
    await page.getByRole('treeitem', { name: 'Ping' }).click({ button: 'right' })
    await expect(page.getByTestId('context-scan_now')).toBeVisible()
    await expect(page.getByTestId('context-pause')).toBeVisible()
    await expect(page.getByTestId('context-delete')).toBeVisible()
    await page.keyboard.press('Escape')
  })

  test('discovery can be started from a device, with its address and group filled in', async ({
    page,
  }) => {
    await page.getByRole('treeitem', { name: /web-01/ }).click({ button: 'right' })
    await page.getByTestId('context-discover').click()
    await expect(page).toHaveURL(/\/discovery\?device=/)
    await expect(page.getByTestId('ranges')).toHaveValue('192.0.2.10')
    await expect(page.getByLabel('Put new devices in').locator('option:checked')).toHaveText(
      'Servers',
    )
  })

  test('pause with a reason, then resume', async ({ page }) => {
    await page.getByRole('button', { name: 'Actions for web-01' }).click()
    await page.getByTestId('action-pause').click()
    await page.getByRole('dialog').getByLabel('Reason').fill('Kernel update')
    await page.getByRole('dialog').getByRole('button', { name: 'Pause' }).click()
    await expect(page.getByRole('treeitem', { name: /web-01/ })).toContainText('Paused')

    await page.getByRole('button', { name: 'Actions for web-01' }).click()
    await page.getByTestId('action-resume').click()
    await expect(page.getByRole('treeitem', { name: /web-01/ })).not.toContainText('Paused')
  })

  test('delete shows exactly what will go, and cancel leaves it alone', async ({ page }) => {
    await page.getByRole('button', { name: 'Actions for web-01' }).click()
    await page.getByTestId('action-delete').click()
    const dialog = page.getByRole('dialog')
    await expect(dialog).toContainText('Delete device web-01?')
    await expect(dialog).toContainText('2 sensors')
    await dialog.getByRole('button', { name: 'Cancel' }).click()
    await expect(page.getByRole('treeitem', { name: /web-01/ })).toBeVisible()
  })

  test('filters narrow the tree by text and by status', async ({ page }) => {
    await page.getByTestId('tree-filter').fill('web')
    await expect(page.getByRole('treeitem', { name: /web-01/ })).toBeVisible()
    await page.getByTestId('tree-filter').fill('does-not-exist')
    await expect(page.getByText('Nothing matches the filter.')).toBeVisible()
    await page.getByRole('button', { name: 'Clear it' }).click()
    await page.getByTestId('filter-down').click()
    await expect(page.getByText('Nothing matches the filter.')).toBeVisible()
    await page.getByRole('button', { name: 'Clear filters' }).click()
    await expect(page.getByRole('treeitem', { name: /web-01/ })).toBeVisible()
  })

  test('the tree can be walked with the keyboard', async ({ page }) => {
    await page.getByRole('treeitem', { name: 'Servers' }).focus()
    await page.keyboard.press('ArrowDown')
    await expect(page.getByRole('treeitem', { name: /web-01/ })).toBeFocused()
    await page.keyboard.press('ArrowRight')
    await page.keyboard.press('ArrowLeft')
    await page.keyboard.press('ArrowUp')
    await expect(page.getByRole('treeitem', { name: 'Servers' })).toBeFocused()
    await page.keyboard.press('Enter')
    await expect(page).toHaveURL(/\/groups\//)
  })
})
