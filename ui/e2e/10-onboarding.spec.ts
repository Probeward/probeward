import { ADMIN_PASSWORD, ADMIN_USER, readState } from './harness'
import { expect, login, test } from './fixtures'
import {
  CSRF,
  hooks,
  hookUrl,
  mailText,
  mailTo,
  NAMES,
  payloadSchema,
  signatureValid,
  treeOf,
  validate,
} from './runtime'

// The pilot's first hour against the real runtime: set up, tell Probeward where to send pages,
// prove each channel works, discover the local machine and watch live data arrive.
test.describe.configure({ mode: 'serial' })

const hookName = () => `oncall-${readState().runId}`
const mailbox = () => `ops-${readState().runId}@example.org`

test.describe('onboarding', () => {
  test('setup creates the administrator and hands over to discovery', async ({ page }) => {
    await page.goto('/')
    await expect(page).toHaveURL(/\/setup$/)
    await page.getByLabel('Username').fill(ADMIN_USER)
    await page.getByLabel(/^Password/).fill(ADMIN_PASSWORD)
    await page.getByLabel('Repeat the password').fill(ADMIN_PASSWORD)
    await page.getByRole('button', { name: 'Create administrator' }).click()
    await expect(page).toHaveURL(/\/discovery$/)
    // The runtime is attached, so the shell does not warn about it.
    await expect(page.getByTestId('runtime-warning')).toHaveCount(0)
  })

  test('mail goes through the configured SMTP server', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto('/settings/global')
    const s = readState()
    await page.getByLabel('Host').fill(s.smtpHost)
    await page.getByLabel('Port').fill(String(s.smtpPort))
    await page.getByLabel('From address').fill('probeward@example.org')
    await page.getByLabel('Encryption').selectOption('none')
    await page.getByRole('button', { name: 'Save email settings' }).click()
    await expect(page.getByText('Email settings saved.')).toBeVisible()
  })

  test('a signed webhook and an email destination, each tested end to end', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto('/settings/destinations')

    await page.getByTestId('add-destination').click()
    let dialog = page.getByRole('dialog')
    await dialog.getByLabel(/^Name/).fill(NAMES.webhook)
    await dialog.getByLabel('Kind').selectOption('webhook')
    await dialog.getByLabel(/^Webhook URL/).fill(hookUrl(hookName()))
    await dialog.getByLabel(/^Signing key/).fill(NAMES.signingKey)
    await dialog.getByRole('button', { name: 'Add destination' }).click()
    await expect(page.getByText(`Created destination ${NAMES.webhook}.`)).toBeVisible()

    await page.getByTestId('add-destination').click()
    dialog = page.getByRole('dialog')
    await dialog.getByLabel(/^Name/).fill(NAMES.email)
    await dialog.getByLabel('Kind').selectOption('email')
    await dialog.getByLabel(/^Recipients/).fill(mailbox())
    await dialog.getByRole('button', { name: 'Add destination' }).click()
    await expect(page.getByText(`Created destination ${NAMES.email}.`)).toBeVisible()

    // The secret parts are never shown back, only the host of the webhook.
    const hookRow = page.getByTestId('destination-row').filter({ hasText: NAMES.webhook })
    await expect(hookRow).not.toContainText(hookName())

    await hookRow.getByTestId('send-test').click()
    await expect(hookRow.getByTestId('test-result')).toContainText('Sent.')
    const received = await hooks(hookName())
    expect(received).toHaveLength(1)
    const body = JSON.parse(received[0]!.body) as Record<string, unknown>
    expect(body.event_type).toBe('test')
    expect(body.test).toBe(true)
    expect(validate(body, payloadSchema())).toEqual([])
    expect(signatureValid(received[0]!, NAMES.signingKey)).toBe(true)
    expect(signatureValid(received[0]!, 'some other key')).toBe(false)

    const mailRow = page.getByTestId('destination-row').filter({ hasText: NAMES.email })
    await mailRow.getByTestId('send-test').click()
    await expect(mailRow.getByTestId('test-result')).toContainText('Sent.')
    await expect.poll(async () => (await mailTo(mailbox())).length).toBe(1)
    const [mail] = await mailTo(mailbox())
    expect(mail!.Subject).toMatch(/test/i)
    expect(await mailText(mail!.ID)).not.toContain(NAMES.signingKey)
  })

  test('discovering 127.0.0.1 finds the local listeners and applying it starts monitoring', async ({
    page,
  }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    const s = readState()
    // A group with short intervals, so the scenarios after this one take seconds, not minutes.
    await page.goto('/tree?view=list')
    await page.getByRole('button', { name: 'Add group' }).click()
    await page.getByRole('dialog').getByLabel(/^Name/).fill(NAMES.group)
    await page.getByRole('dialog').getByRole('button', { name: 'Add group' }).click()
    await expect(page.getByRole('treeitem', { name: NAMES.group })).toBeVisible()
    const group = (await treeOf(page.request)).groups.find((g) => g.name === NAMES.group)!
    const fast = await page.request.patch(`/api/v1/nodes/group/${group.id}/settings`, {
      headers: CSRF,
      data: {
        settings: { interval_secs: 2, timeout_secs: 1, failure_count: 2, repeat_interval_secs: 0 },
        version: group.version,
      },
    })
    expect(fast.ok(), await fast.text()).toBe(true)

    await page.goto('/discovery')
    await page.getByTestId('ranges').fill('127.0.0.1')
    await page.getByTestId('tcp-ports').fill(`${s.tcpTargetPort}, ${s.httpTargetPort}`)
    await page.getByLabel('Put new devices in').selectOption({ label: NAMES.group })
    await page.getByTestId('next').click()
    await page.getByTestId('next').click()
    await page
      .getByLabel('Notification destination')
      .selectOption({ label: `${NAMES.webhook} (webhook)` })
    await page.getByTestId('start-discovery').click()

    await expect(page).toHaveURL(/\/discovery\/[0-9a-f-]+$/)
    await expect(page.getByTestId('job-progress')).toHaveAttribute('data-status', 'finished', {
      timeout: 30_000,
    })
    await expect(page.getByTestId('job-progress')).toContainText('1 of 1 scanned, 1 responded')
    const row = page.getByTestId('result-row').filter({ hasText: '127.0.0.1' })
    await expect(row).toBeVisible()
    await expect(row.getByTestId('preview')).toContainText('New device. Applying adds: Ping')
    await expect(row.getByTestId('preview')).toContainText(`TCP ${s.tcpTargetPort}`)
    await row.getByRole('button', { name: 'Details' }).click()
    await expect(row).toContainText(`TCP port ${s.tcpTargetPort}: worked`)
    await expect(row).toContainText(`TCP port ${s.httpTargetPort}: worked`)

    // Selecting the address lists its sensors, ticked as proposed; they can be chosen one by
    // one. None, then Ping alone: the TCP check is left out. The later scenarios add it again.
    await row.getByLabel('Select 127.0.0.1').check()
    const picks = row.getByTestId('sensor-picks')
    await expect(picks).toContainText('Sensors to add (2 of 2)')
    const pick = (name: string) =>
      picks.getByTestId('sensor-pick').filter({ hasText: name }).getByRole('checkbox')
    await expect(pick(`TCP ${s.tcpTargetPort}`)).toBeChecked()
    await picks.getByTestId('picks-none').click()
    await expect(picks).toContainText('Sensors to add (0 of 2)')
    await pick('Ping').check()
    await expect(picks).toContainText('Sensors to add (1 of 2)')
    await page.getByTestId('apply').click()
    await expect(page.getByTestId('applied')).toContainText('new device')
    const sensorsOf127 = async () => {
      const tree = await treeOf(page.request)
      const local = tree.devices.find((d) => d.address === '127.0.0.1')!
      return tree.sensors.filter((x) => x.device_id === local.id).map((x) => x.name)
    }
    expect(await sensorsOf127()).toEqual(['Ping'])
    await expect(page.getByTestId('applied')).toContainText(
      'incidents now go to the destination chosen for this discovery',
    )
    await expect(row).toContainText('applied')

    // Applying the address again with the defaults adds only what the device still lacks.
    const jobId = new URL(page.url()).pathname.split('/').pop()!
    const again = await page.request.post(`/api/v1/discovery/jobs/${jobId}/apply`, {
      headers: CSRF,
      data: { addresses: ['127.0.0.1'] },
    })
    expect(again.ok(), await again.text()).toBe(true)
    expect((await again.json()).applied[0].sensors_created).toBe(1)
    expect((await sensorsOf127()).sort()).toEqual(
      expect.arrayContaining(['Ping', expect.stringContaining(`TCP ${s.tcpTargetPort}`)]),
    )
    expect(await sensorsOf127()).toHaveLength(2)
  })

  test('a web check added by hand reports live, without a reload', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    const s = readState()
    const device = (await treeOf(page.request)).devices.find((d) => d.address === '127.0.0.1')!
    await page.goto(`/devices/${device.id}`)
    await page.getByRole('button', { name: `Actions for ${device.name}` }).click()
    await page.getByTestId('action-add_sensor').click()
    const dialog = page.getByRole('dialog')
    await dialog.getByLabel('Kind').selectOption({ label: 'HTTP status' })
    await dialog.getByLabel(/^Name/).fill(NAMES.http)
    await dialog.getByLabel(/^Port/).fill(String(s.httpTargetPort))
    await dialog.getByRole('button', { name: 'Add sensor' }).click()
    await expect(page).toHaveURL(/\/sensors\//)
    await expect(page.getByTestId('node-title')).toHaveText(NAMES.http)

    await page.goto('/tree?view=list')
    await expect(page.getByTestId('live-indicator')).toHaveAttribute('data-state', 'live')
    await page.evaluate(() => ((window as unknown as { __stays: number }).__stays = 1))
    await page.getByRole('button', { name: `Expand ${device.name}` }).click()
    // The rows fill in through pushed events and refetches, never a page reload.
    for (const name of [NAMES.http, 'Ping']) {
      await expect(page.getByRole('treeitem', { name }).first()).toContainText('Up')
    }
    await expect(
      page.getByRole('treeitem', { name: new RegExp(`TCP ${s.tcpTargetPort}`) }),
    ).toContainText('Up')
    expect(await page.evaluate(() => (window as unknown as { __stays?: number }).__stays)).toBe(1)
  })
})
