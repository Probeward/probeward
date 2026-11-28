import { ADMIN_PASSWORD, ADMIN_USER, readState } from './harness'
import { expect, login, test } from './fixtures'
import {
  events,
  hooks,
  NAMES,
  payloadSchema,
  sensorNamed,
  signatureValid,
  startWebTarget,
  stopWebTarget,
  validate,
} from './runtime'

// PRD acceptance: a real failure pages exactly once, an acknowledgement records who and why,
// and recovery closes the incident with exactly one recovery message. Builds on 10-onboarding.
test.describe.configure({ mode: 'serial' })

const hookName = () => `oncall-${readState().runId}`
const NOTE = 'Restarting the web service'

test.describe('first alert', () => {
  test.afterAll(async () => {
    // Leave the target running for the specs after this one, whatever happened here.
    await startWebTarget()
  })

  test('a stopped web service pages once, is acknowledged, and recovers once', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    const sensor = await sensorNamed(page.request, NAMES.http)
    await page.goto(`/sensors/${sensor.id}`)
    const health = page.getByTestId('status-block')
    await expect(health).toContainText('Up')
    const testsBefore = (await events(hookName(), 'test')).length

    await stopWebTarget()
    // Shown live. A refused connection is a failed poll, so freshness turns to Collection
    // failure while health keeps the last measured value. The first failure is visible and
    // opens nothing; the second (failure_count 2 on the group) opens the incident.
    await expect(health).toContainText('Collection failure')
    await expect(health).toContainText('connection refused')
    await expect(health).toContainText('Up')
    const openLink = page.getByRole('link', { name: 'Open incident' })
    await expect(page.getByTestId('failures-in-a-row')).toContainText('1 failed poll in a row')
    await expect(openLink).toHaveCount(0)
    await expect(page.getByTestId('failures-in-a-row')).toContainText(/[2-9] failed polls in a row/)
    await expect(openLink).toBeVisible()

    await expect.poll(async () => (await events(hookName(), 'opened')).length).toBe(1)
    const [opened] = await events(hookName(), 'opened')
    expect(validate(opened, payloadSchema())).toEqual([])
    expect(opened!.simulated).toBe(false)
    expect((opened!.sensor as { name: string }).name).toBe(NAMES.http)
    expect(String(opened!.summary)).toContain(NAMES.http)
    const raw = (await hooks(hookName())).find((h) => h.body.includes('"opened"'))!
    expect(signatureValid(raw, NAMES.signingKey)).toBe(true)
    expect(raw.headers['x-probeward-event-type']).toBe('opened')
    expect(raw.body).not.toContain(NAMES.signingKey)

    // The alarms list has it; acknowledge from the incident page with a note.
    await page.goto('/alarms')
    const row = page
      .getByTestId('open-incidents')
      .getByTestId('incident-row')
      .filter({ hasText: NAMES.http })
    await expect(row).toHaveCount(1)
    await row.getByRole('link').first().click()
    await expect(page).toHaveURL(/\/alarms\/[0-9a-f-]+$/)
    const incidentUrl = page.url()
    await expect(page.getByText('incident (open)')).toBeVisible()
    await expect(page.getByTestId('facts')).toContainText('What triggered it')
    await expect(page.getByTestId('deliveries')).toContainText(NAMES.webhook)
    await expect(page.getByTestId('delivery-row').first()).toContainText('Delivered')
    await page.getByRole('button', { name: 'Acknowledge' }).click()
    const dialog = page.getByRole('dialog')
    await dialog.getByLabel(/^Note/).fill(NOTE)
    await dialog.getByRole('button', { name: 'Acknowledge' }).click()
    await expect(page.getByTestId('acked-by')).toHaveText(ADMIN_USER)
    await expect(page.getByText(NOTE).first()).toBeVisible()

    // An acknowledgement is not a notification: still exactly one page.
    expect(await events(hookName(), 'opened')).toHaveLength(1)

    await startWebTarget()
    // Closed live, on the page that is open.
    await expect(page.getByText('incident (closed)')).toBeVisible()
    await expect.poll(async () => (await events(hookName(), 'recovered')).length).toBe(1)
    const [recovered] = await events(hookName(), 'recovered')
    expect(validate(recovered, payloadSchema())).toEqual([])
    expect((recovered!.incident as { id: string }).id).toBe((opened!.incident as { id: string }).id)
    await expect(page.getByTestId('delivery-row')).toHaveCount(2)
    await expect(page.getByTestId('delivery-row').filter({ hasText: 'Recovered' })).toContainText(
      'Delivered',
    )
    // Exactly one of each, and nothing else besides the earlier test message.
    const all = await hooks(hookName())
    expect(all).toHaveLength(testsBefore + 2)

    // The incident's own timeline tells the story, including the deliveries and the ack.
    await page.goto(incidentUrl)
    const timeline = page.getByTestId('timeline-list')
    await expect(timeline).toContainText('Delivery')
    await expect(timeline).toContainText(ADMIN_USER)
    await expect(timeline.getByTestId('timeline-entry')).not.toHaveCount(0)
    await expect(page.getByText(`Acknowledged by ${ADMIN_USER}: ${NOTE}`)).toBeVisible()

    // And the sensor is back to Up.
    await page.goto(`/sensors/${sensor.id}`)
    await expect(health).toContainText('Up')
    await expect(page.getByRole('link', { name: 'Open incident' })).toHaveCount(0)
  })
})
