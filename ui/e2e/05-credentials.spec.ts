import { ADMIN_PASSWORD, ADMIN_USER } from './harness'
import { expect, login, test } from './fixtures'

const SECRET = 'community-string-that-must-not-leak'

test.describe('credentials are write-only', () => {
  test.beforeEach(async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
  })

  test('an empty list says what credentials are for', async ({ page }) => {
    await page.goto('/settings/credentials')
    await expect(page.getByTestId('credentials-empty')).toContainText('Discovery needs')
  })

  test('create one and never see its value again', async ({ page }) => {
    await page.goto('/settings/credentials')
    await page.getByTestId('add-credential').click()
    const dialog = page.getByRole('dialog')
    // The form says so before anything is typed.
    await expect(dialog.getByTestId('write-only-note')).toContainText('never shown again')
    await dialog.getByLabel('Name').fill('Read-only SNMP')
    await dialog.getByLabel('Community').fill(SECRET)
    await dialog.getByRole('button', { name: 'Add credential' }).click()

    const row = page.getByTestId('credential-row').filter({ hasText: 'Read-only SNMP' })
    await expect(row).toBeVisible()
    await expect(row).toContainText('SNMP v1/v2c')
    await expect(page.locator('body')).not.toContainText(SECRET)

    // Neither the list nor the detail endpoint returns it.
    const list = await page.request.get('/api/v1/credentials')
    expect(await list.text()).not.toContain(SECRET)
    const [created] = (await list.json()) as { id: string }[]
    const detail = await page.request.get(`/api/v1/credentials/${created!.id}`)
    expect(await detail.text()).not.toContain(SECRET)

    // Replacing starts from an empty field: there is nothing to reveal.
    await row.getByRole('button', { name: 'Replace Read-only SNMP' }).click()
    await expect(page.getByRole('dialog')).toContainText('never shown again')
    // The stored value is not offered for editing; replacing means typing a new one.
    await expect(page.getByRole('dialog').getByLabel('Community')).toHaveCount(0)
    await page.getByRole('dialog').getByLabel('Replace the stored value').check()
    await expect(page.getByRole('dialog').getByLabel('Community')).toHaveValue('')
    await expect(page.locator('input[type="text"]').filter({ hasText: SECRET })).toHaveCount(0)
    expect(await page.content()).not.toContain(SECRET)
    await page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click()
  })

  test('a credential that is in use cannot be deleted, and the dialog says where', async ({
    page,
  }) => {
    await page.goto('/tree?view=list')
    await page.getByRole('treeitem', { name: 'Servers' }).click({ button: 'right' })
    await page.getByTestId('context-open').click()
    const snmp = page.getByTestId('setting-snmp_credential')
    await snmp.getByTestId('override-snmp_credential').click()
    await snmp.getByRole('combobox').selectOption({ label: 'Read-only SNMP (snmp_v2c)' })
    await snmp.getByTestId('save-override').click()
    await expect(snmp.getByTestId('effective-value')).toHaveText('Read-only SNMP')

    await page.goto('/settings/credentials')
    await page.getByRole('button', { name: 'Delete Read-only SNMP' }).click()
    await expect(page.getByRole('dialog')).toContainText('is still in use')
    await expect(page.getByRole('dialog')).toContainText('group Servers')
    await page.getByRole('dialog').getByRole('button', { name: 'Understood' }).click()
  })

  test('a credential can be added from the node that needs it', async ({ page }) => {
    await page.goto('/tree?view=list')
    await page.getByRole('treeitem', { name: 'Servers' }).click({ button: 'right' })
    await page.getByTestId('context-open').click()
    const ssh = page.getByTestId('setting-ssh_credential')
    await ssh.getByTestId('override-ssh_credential').click()
    await ssh.getByTestId('new-credential').click()
    const dialog = page.getByRole('dialog')
    await dialog.getByRole('textbox', { name: 'Name', exact: true }).fill('Linux hosts')
    await dialog.getByLabel('User name').fill('monitor')
    await dialog.getByLabel('Password').fill(SECRET)
    await page.screenshot({ path: 'test-results/new-credential-dialog.png' })
    await dialog.getByRole('button', { name: 'Add credential' }).click()
    await expect(dialog).toHaveCount(0)
    await expect(ssh.getByRole('combobox').locator('option:checked')).toHaveText(
      'Linux hosts (ssh_password)',
    )
    await page.screenshot({ path: 'test-results/new-credential-chosen.png' })
    await ssh.getByTestId('save-override').click()
    await expect(ssh.getByTestId('effective-value')).toHaveText('Linux hosts')
  })

  test('a credential read from OpenBao keeps only where to find it', async ({ page }) => {
    await page.goto('/settings/credentials')
    await page.getByTestId('add-credential').click()
    const dialog = page.getByRole('dialog')
    await dialog.getByLabel('Name').fill('Linux hosts in OpenBao')
    await dialog.getByTestId('credential-kind').selectOption('ssh_password')
    await dialog.getByTestId('credential-source').selectOption('openbao')
    await expect(dialog.getByTestId('write-only-note')).toContainText('OpenBao')
    await dialog.getByTestId('reference-mount').fill('monitoring')
    await dialog.getByTestId('reference-path').fill('probeward/linux')
    // No value is asked for: the form takes the keys of the secret, not what they hold.
    await expect(dialog.getByLabel('Password', { exact: true })).toHaveCount(0)
    await page.screenshot({ path: 'e2e/screenshots/docs/openbao-credential-dialog-light.png' })
    await dialog.getByRole('button', { name: 'Add credential' }).click()

    const row = page.getByTestId('credential-row').filter({ hasText: 'Linux hosts in OpenBao' })
    await expect(row.getByTestId('credential-reference')).toContainText(
      'OpenBao: monitoring/probeward/linux',
    )
    await expect(row.getByTestId('credential-reference')).toContainText('not read by the core yet')
    await page.screenshot({ path: 'e2e/screenshots/docs/openbao-credential-row-light.png' })

    const list = await page.request.get('/api/v1/credentials')
    const created = (
      (await list.json()) as { name: string; source: string; reference: unknown }[]
    ).find((c) => c.name === 'Linux hosts in OpenBao')
    expect(created?.source).toBe('openbao')
    expect(created?.reference).toMatchObject({ mount: 'monitoring', path: 'probeward/linux' })

    // Editing starts from the reference, which holds no secret.
    await row.getByRole('button', { name: 'Replace Linux hosts in OpenBao' }).click()
    await page.getByRole('dialog').getByLabel('Change where the value is read from').check()
    await expect(page.getByRole('dialog').getByTestId('reference-path')).toHaveValue(
      'probeward/linux',
    )
    await page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click()
    await row.getByRole('button', { name: 'Delete Linux hosts in OpenBao' }).click()
    await expect(page.getByRole('dialog')).toContainText('The secret stays in OpenBao')
    await page.getByRole('dialog').getByRole('button', { name: 'Delete' }).click()
    await expect(row).toHaveCount(0)
  })
})

test.describe('notification destinations', () => {
  test.beforeEach(async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
  })

  test('create a webhook and show the real result of a test', async ({ page, problems }) => {
    await page.goto('/settings/destinations')
    await expect(page.getByTestId('destinations-empty')).toBeVisible()
    await page.getByTestId('add-destination').click()
    const dialog = page.getByRole('dialog')
    await dialog.getByLabel('Name').fill('On-call webhook')
    await dialog.getByLabel('Kind').selectOption('webhook')
    await dialog.getByLabel('Webhook URL').fill('http://127.0.0.1:9/hook-token')
    await dialog.getByRole('button', { name: 'Add destination' }).click()
    const row = page.getByTestId('destination-row').filter({ hasText: 'On-call webhook' })
    await expect(row).toBeVisible()
    // The URL (it can carry a token) is not shown back.
    await expect(row).not.toContainText('hook-token')

    await row.getByTestId('send-test').click()
    // Without the runtime the test cannot be sent; the page reports exactly that.
    await expect(row.getByTestId('test-result')).toContainText('Failed.')
    // The browser logs the refused request itself; the page shows it properly.
    problems.list.length = 0
  })

  test('the shell warning can be hidden for good and brought back', async ({ page }) => {
    await page.goto('/settings/global')
    await page.getByTestId('dismiss-heartbeat-warning').click()
    await expect(page.getByTestId('heartbeat-warning')).toHaveCount(0)
    await page.reload()
    await expect(page.getByTestId('restore-heartbeat-warning')).toBeVisible()
    await expect(page.getByTestId('heartbeat-warning')).toHaveCount(0)
    await page.getByTestId('restore-heartbeat-warning').click()
    await expect(page.getByTestId('heartbeat-warning')).toBeVisible()
  })

  test('the heartbeat setting clears the shell warning', async ({ page }) => {
    await page.goto('/settings/global')
    await expect(page.getByTestId('heartbeat-warning')).toBeVisible()
    await page.getByTestId('heartbeat-url').fill('http://127.0.0.1:9/ping/abc')
    await page.getByTestId('save-heartbeat').click()
    await expect(page.getByText('Heartbeat saved.')).toBeVisible()
    await expect(page.getByTestId('heartbeat-warning')).toHaveCount(0)
  })
})
