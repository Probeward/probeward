import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import type { Page } from '@playwright/test'
import { ADMIN_PASSWORD, ADMIN_USER, UI_DIR } from './harness'
import { expect, login, test } from './fixtures'
import { CSRF, statusOf } from './runtime'
import { SENSOR_SHOTS, type SensorShot } from './sensor-shots'
import { ensureTarget, localTargets, TARGETS, type Hide } from './sensor-targets'
import { setTheme, shoot } from './shots'

// Pictures of every sensor kind in SENSOR_SHOTS watching a real target, in both themes, for the
// documentation pages under docs/sensors. Each case photographs the "Add sensor" form filled in
// with the kind's parameters, then the sensor's own page once it has polled enough for its
// channels and chart to show something. Nothing here asserts on the monitored values: they are
// the target's, and a person looks at the pictures.
//
// Cases for a lab target that is not configured are skipped. Lab machines are never named in a
// picture: the DOM text is rewritten before each shot (see `hideIdentity`) and the shot is
// refused if anything that should be hidden is still on the page.
const OUT = join(UI_DIR, 'e2e', 'screenshots', 'sensors')

test.describe.configure({ mode: 'serial' })
test.use({ viewport: { width: 1440, height: 900 } })

interface KindInfo {
  kind: string
  display_name: string
}

/** Rewrites the page's text so a lab machine's address, names and account are not shown. */
async function hideIdentity(page: Page, hide: Hide[]) {
  if (hide.length === 0) return
  const rules = hide.map((h) => ({ pattern: h.pattern, replacement: h.replacement }))
  await page.evaluate((rs) => {
    const compiled = rs.map((r) => ({ re: new RegExp(r.pattern, 'gi'), to: r.replacement }))
    const clean = (s: string) => compiled.reduce((acc, r) => acc.replace(r.re, r.to), s)
    const walk = (root: Node) => {
      const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT)
      for (let n = w.nextNode(); n; n = w.nextNode()) {
        const v = n.nodeValue ?? ''
        const c = clean(v)
        if (c !== v) n.nodeValue = c
      }
      for (const el of root instanceof Element ? root.querySelectorAll('input, textarea') : []) {
        const i = el as HTMLInputElement
        const c = clean(i.value)
        if (c !== i.value) i.value = c
      }
    }
    walk(document.body)
    // The live stream and the charts redraw text after the first pass.
    new MutationObserver((ms) => {
      for (const m of ms)
        walk(m.target.nodeType === Node.TEXT_NODE ? m.target.parentNode! : m.target)
    }).observe(document.body, { subtree: true, childList: true, characterData: true })
  }, rules)
  // Playwright's own check of what a person would read: the rewrite must have left nothing.
  const text = await page.locator('body').innerText()
  for (const h of hide) {
    expect(
      text.match(new RegExp(h.pattern, 'i')),
      `text that should be hidden: ${h.pattern.length} chars`,
    ).toBeNull()
  }
}

function humanise(key: string): string {
  return key.charAt(0).toUpperCase() + key.slice(1).replace(/_/g, ' ')
}

/** Types a kind's parameters into the open "Add sensor" form, field by field. */
async function fillParams(page: Page, params: Record<string, unknown>) {
  const dialog = page.getByRole('dialog')
  for (const [key, value] of Object.entries(params)) {
    // The sensor's own Name comes first, so a parameter called `name` is the last match.
    const field = dialog.getByLabel(new RegExp(`^${humanise(key)}(?: \\*)?$`)).last()
    if (typeof value === 'boolean') {
      // A switch that starts on and is meant to be off has to be turned off.
      if (value) await field.check()
      else await field.uncheck()
    } else if (Array.isArray(value) && value.some((v) => typeof v === 'object' && v !== null))
      // A list of objects is edited as JSON text.
      await field.fill(JSON.stringify(value, null, 2))
    else if (Array.isArray(value)) await field.fill(value.join(', '))
    else if ((await field.evaluate((e) => e.tagName)) === 'SELECT')
      await field.selectOption(String(value))
    else await field.fill(String(value))
  }
}

/** Distinct successful polls are told apart by when the last good one was taken. */
async function waitForPolls(page: Page, sensorId: string) {
  const seen = new Set<string>()
  await expect
    .poll(
      async () => {
        const s = await statusOf(page, sensorId)
        if (s?.last_good_at) seen.add(String(s.last_good_at))
        const values = (s?.last_values ?? []) as { value: number | null }[]
        // Rate channels have no value until the second poll; a channel that never has one
        // (nothing to count yet) does not hold the picture back past the fifth poll.
        return seen.size >= 3 && (values.every((v) => v.value !== null) || seen.size >= 5)
      },
      {
        timeout: 120_000,
        intervals: [1000],
        message: 'the sensor should have polled successfully at least three times',
      },
    )
    .toBe(true)
}

/** The sources already made in this run, by target and key. */
const madeSources = new Map<string, string>()

let kinds: KindInfo[] = []

test.beforeAll(async ({ browser, baseURL }) => {
  mkdirSync(OUT, { recursive: true })
  const page = await browser.newPage({ baseURL })
  // Run on its own (`-g "sensor screenshots"`) against a fresh server, there is no administrator
  // yet; after the scenarios there is, and the setup page is not offered again.
  await page.goto('/')
  await page.waitForURL(/\/(setup|login)$/)
  if (new URL(page.url()).pathname === '/setup') {
    await page.getByLabel('Username').fill(ADMIN_USER)
    await page.getByLabel(/^Password/).fill(ADMIN_PASSWORD)
    await page.getByLabel('Repeat the password').fill(ADMIN_PASSWORD)
    await page.getByRole('button', { name: 'Create administrator' }).click()
    await expect(page).toHaveURL(/\/discovery$/)
  } else {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
  }
  kinds = (await (await page.request.get('/api/v1/sensor-kinds')).json()) as KindInfo[]
  await page.close()
})

for (const shot of SENSOR_SHOTS) {
  test(`sensor screenshots: ${shot.kind}`, async ({ page }) => {
    test.setTimeout(240_000)
    const target = TARGETS[shot.target]
    test.skip(target.unavailable() !== null, target.unavailable() ?? '')
    const lacking = (shot.needs ?? []).filter((v) => !process.env[v])
    test.skip(lacking.length > 0, `${lacking.join(', ')} not set`)
    const info = kinds.find((k) => k.kind === shot.kind)
    expect(info, `${shot.kind} is not a sensor kind this build has`).toBeDefined()
    await run(page, shot, info!)
  })
}

async function run(page: Page, shot: SensorShot, info: KindInfo) {
  const target = TARGETS[shot.target]
  const name = shot.name ?? info.display_name
  const hide = target.hide()

  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  const deviceId = await ensureTarget(page.request, shot.target)
  // The sensors a derived sensor reads are ordinary ones, made first and left to poll.
  const sources: Record<string, string> = {}
  for (const src of shot.sources ?? []) {
    // Cases share their sources: made again, they would be listed twice in every picker.
    const known = madeSources.get(`${shot.target}/${src.key}`)
    if (known) {
      sources[src.key] = known
      continue
    }
    const r = await page.request.post('/api/v1/sensors', {
      headers: CSRF,
      data: {
        device_id: deviceId,
        kind: src.kind,
        name: src.name,
        params: { ...target.sensorParams(), ...src.params(localTargets()) },
      },
    })
    expect(r.ok(), await r.text()).toBe(true)
    sources[src.key] = ((await r.json()) as { id: string }).id
    madeSources.set(`${shot.target}/${src.key}`, sources[src.key]!)
  }
  for (const src of shot.sources ?? []) if (!src.down) await waitForPolls(page, sources[src.key]!)
  const params = { ...target.sensorParams(), ...shot.params(localTargets(), sources) }

  // The form scrolls inside the dialog; a tall window shows all of its fields in the picture.
  await page.setViewportSize({ width: 1440, height: 1800 })
  // The form, filled in but not sent: the sensor is made through the API so every case gets
  // exactly the parameters it lists, whatever the form can type.
  for (const theme of ['light', 'dark'] as const) {
    await page.goto(`/devices/${deviceId}`)
    await setTheme(page, theme)
    await page.getByRole('button', { name: `Actions for ${target.device().name}` }).click()
    await page.getByTestId('action-add_sensor').click()
    const dialog = page.getByRole('dialog')
    await dialog.getByLabel('Kind').selectOption({ label: info.display_name })
    await dialog.getByLabel(/^Name/).first().fill(name)
    if (shot.fill) await shot.fill(page, sources)
    else await fillParams(page, shot.params(localTargets(), sources))
    // The form scrolls to the last field typed in; the picture starts at the top, with the kind.
    await dialog.evaluate((d) => {
      for (const el of [d, ...d.querySelectorAll('*')]) el.scrollTop = 0
    })
    await hideIdentity(page, hide)
    await shoot(page, join(OUT, `${shot.kind}-form-${theme}.png`))
    await dialog.getByRole('button', { name: 'Cancel' }).click()
    await expect(dialog).toBeHidden()
  }

  const created = await page.request.post('/api/v1/sensors', {
    headers: CSRF,
    data: { device_id: deviceId, kind: shot.kind, name, params },
  })
  expect(created.ok(), await created.text()).toBe(true)
  const sensor = (await created.json()) as { id: string }
  if (shot.feed) {
    // A receiver sensor watches its device from its first poll; what is sent before that is
    // dropped. So wait for one poll, send, and let the following polls count it.
    await expect
      .poll(async () => (await statusOf(page, sensor.id))?.last_good_at ?? null, {
        timeout: 60_000,
        intervals: [500],
      })
      .not.toBeNull()
    await shot.feed(localTargets())
  }
  await waitForPolls(page, sensor.id)

  // Taller than the other pictures, so the channels and the charts below them fit.
  await page.setViewportSize({ width: 1440, height: 1500 })
  for (const theme of ['light', 'dark'] as const) {
    await page.goto(`/sensors/${sensor.id}`)
    await setTheme(page, theme)
    await expect(page.getByTestId('node-title')).toHaveText(name)
    await expect(page.getByTestId('channels')).toBeVisible()
    // A receiver sensor keeps what it matched, and the page lists it.
    if (shot.feed) await expect(page.getByTestId('sensor-event').first()).toBeVisible()
    // A sensor whose entries have tables behind a disclosure (the flow sensors) shows the first open.
    if (shot.openEvent) await page.getByTestId('sensor-event').first().locator('summary').click()
    // The default range reads hourly rollups, which a sensor made a minute ago does not have yet;
    // the last hour is drawn from the polls themselves.
    await page.getByRole('button', { name: '1 h', exact: true }).click()
    await expect(page.getByTestId('chart').first().locator('canvas')).toBeVisible()
    // Clicking the range scrolled the page; a sensor with many channels is taller than the
    // picture, and the picture starts at the top.
    await page.evaluate(() => {
      for (const el of document.querySelectorAll('*')) el.scrollTop = 0
    })
    await hideIdentity(page, hide)
    await shoot(page, join(OUT, `${shot.kind}-sensor-${theme}.png`))
  }
}
