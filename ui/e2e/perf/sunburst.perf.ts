import { gzipSync } from 'node:zlib'
import { expect, test, type Page, type Route } from '@playwright/test'
import { generateTree } from '../../src/lib/testData'

// Measures the sunburst at 1k, 10k and 50k sensors in Chromium: the tree payload, first
// render, a burst of 500 status changes, the JavaScript heap, hovering, and frames during a
// zoom. Prints one table; nothing here fails on a number.

const SIZES = (process.env.PERF_SIZES ?? '1000,10000,50000').split(',').map(Number)
const BURST = 500

interface Row {
  sensors: number
  payloadKiB: number
  gzipKiB: number
  parseMs: number
  firstArcMs: number
  renderAfterDataMs: number
  arcs: number
  domNodes: number
  heapMiB: number
  burstDrawnMs: number
  burstSettledMs: number
  burstLongestTaskMs: number
  burstBlockedMs: number
  hoverMs: number
  zoomFps: number
  zoomWorstFrameMs: number
  zoomLongTasks: string
}
const rows: Row[] = []

test.afterAll(() => {
  console.table(rows)
})

async function signIn(page: Page) {
  const r = await page.request.post('/api/v1/auth/login', {
    headers: { 'X-Probeward-CSRF': '1' },
    data: { username: process.env.PERF_USER ?? 'admin', password: process.env.PERF_PASSWORD ?? '' },
  })
  expect(r.ok(), 'set PERF_USER and PERF_PASSWORD for the server at PERF_BASE_URL').toBe(true)
}

/** Clicks or points at an arc at a point inside it. */
async function pointAt(page: Page, selector: string, click = false) {
  const svg = (await page.getByTestId('sunburst').boundingBox())!
  const [x, y] = (await page.locator(selector).first().getAttribute('data-point'))!
    .split(',')
    .map(Number)
  if (click) await page.mouse.dblclick(svg.x + x!, svg.y + y!)
  else await page.mouse.move(svg.x + x!, svg.y + y!)
}

/** Counts animation frames for a while, as the page sees them. */
function countFrames(page: Page, ms: number) {
  return page.evaluate(
    (ms) =>
      new Promise<{ frames: number; worst: number }>((resolve) => {
        let frames = 0
        let worst = 0
        let last = performance.now()
        const end = last + ms
        const tick = (t: number) => {
          frames++
          worst = Math.max(worst, t - last)
          last = t
          if (t < end) requestAnimationFrame(tick)
          else resolve({ frames, worst })
        }
        requestAnimationFrame(tick)
      }),
    ms,
  )
}

for (const sensors of SIZES) {
  test(`sunburst with ${sensors} sensors`, async ({ page, context }) => {
    await signIn(page)
    const tree = generateTree(sensors)
    const body = JSON.stringify(tree)

    // The burst: half of the healthy sensors chosen go down, spread over the whole estate.
    const step = Math.max(1, Math.floor(tree.sensors.length / BURST))
    const burst = tree.sensors
      .filter((_, i) => i % step === 0)
      .slice(0, BURST)
      .map(
        (s) =>
          `event: sensor_status_changed\ndata: ${JSON.stringify({
            type: 'sensor_status_changed',
            sensor_id: s.id,
            status: { ...s.status!, health: s.status!.health === 'down' ? 'up' : 'down' },
          })}\n\n`,
      )
      .join('')

    let release: (() => void) | null = null
    const released = new Promise<void>((r) => (release = r))
    let streams = 0
    await page.route(
      (url) => url.pathname === '/api/v1/tree',
      (route) => route.fulfill({ status: 200, contentType: 'application/json', body }),
    )
    await page.route(
      (url) => url.pathname === '/api/v1/events',
      async (route: Route) => {
        // The first stream delivers the burst when asked; later reconnects stay silent.
        if (streams++ > 0) return
        await released
        await route.fulfill({
          status: 200,
          contentType: 'text/event-stream',
          body: `retry: 600000\n\n${burst}`,
        })
      },
    )

    await page.goto('/tree?view=sunburst')
    await page.waitForFunction(() => document.querySelectorAll('[data-testid="arc"]').length > 0, {
      timeout: 300_000,
    })
    const load = await page.evaluate(() => {
      const now = performance.now()
      const res = performance
        .getEntriesByType('resource')
        .find((e) => new URL(e.name).pathname === '/api/v1/tree') as
        PerformanceResourceTiming | undefined
      return { firstArc: now, treeArrived: res?.responseEnd ?? 0 }
    })
    const parseMs = await page.evaluate(async () => {
      const text = await (await fetch('/api/v1/tree')).text()
      const t = performance.now()
      JSON.parse(text)
      return performance.now() - t
    })
    await page.waitForTimeout(500)

    const counts = await page.evaluate(() => ({
      arcs: document.querySelectorAll('[data-testid="arc"]').length,
      dom: document.getElementsByTagName('*').length,
    }))
    const cdp = await context.newCDPSession(page)
    await cdp.send('HeapProfiler.collectGarbage')
    const heap = (await cdp.send('Runtime.getHeapUsage')) as { usedSize: number }

    // Hover: from the pointer arriving to the card being on screen.
    await page.mouse.move(1, 1)
    const hoverStart = Date.now()
    await pointAt(page, '[data-testid="arc"][data-arc^="sensor:"], [data-testid="arc"]')
    await page.getByTestId('sunburst-card').waitFor()
    const hoverMs = Date.now() - hoverStart
    await page.mouse.move(1, 1)

    // The burst: from the stream answering to the last change on screen.
    await page.evaluate(() => {
      const w = window as unknown as {
        __long: number[]
        __first: number
        __lastMutation: number
        __t0: number
      }
      w.__long = []
      w.__first = 0
      w.__lastMutation = 0
      new PerformanceObserver((list) => {
        for (const e of list.getEntries()) w.__long.push(e.duration)
      }).observe({ type: 'longtask' })
      new MutationObserver(() => {
        w.__lastMutation = performance.now()
        w.__first ||= w.__lastMutation
      }).observe(document.querySelector('[data-testid="sunburst"]')!, {
        subtree: true,
        attributes: true,
        childList: true,
      })
      w.__t0 = performance.now()
    })
    release!()
    await page.waitForTimeout(3000)
    const burstStats = await page.evaluate(() => {
      const w = window as unknown as {
        __long: number[]
        __first: number
        __lastMutation: number
        __t0: number
      }
      const out = {
        drawn: w.__first ? w.__first - w.__t0 : -1,
        settled: w.__lastMutation ? w.__lastMutation - w.__t0 : -1,
        longest: Math.max(0, ...w.__long),
        blocked: w.__long.reduce((a, b) => a + Math.max(0, b - 50), 0),
      }
      w.__long = []
      return out
    })

    // Zoom into the first site and count frames while it moves.
    const frames = countFrames(page, 700)
    await pointAt(page, '[data-arc^="group:site-"]', true)
    const f = await frames
    const zoomLong = await page.evaluate(() =>
      (window as unknown as { __long: number[] }).__long.map(Math.round),
    )
    await expect(page.getByTestId('sunburst')).toHaveAttribute('aria-label', /^Overview of group/)

    rows.push({
      sensors,
      payloadKiB: Math.round(body.length / 1024),
      gzipKiB: Math.round(gzipSync(body).length / 1024),
      parseMs: Math.round(parseMs),
      firstArcMs: Math.round(load.firstArc),
      renderAfterDataMs: Math.round(load.firstArc - load.treeArrived),
      arcs: counts.arcs,
      domNodes: counts.dom,
      heapMiB: Math.round((heap.usedSize / 1048576) * 10) / 10,
      burstDrawnMs: Math.round(burstStats.drawn),
      burstSettledMs: Math.round(burstStats.settled),
      burstLongestTaskMs: Math.round(burstStats.longest),
      burstBlockedMs: Math.round(burstStats.blocked),
      hoverMs,
      zoomFps: Math.round(f.frames / 0.7),
      zoomWorstFrameMs: Math.round(f.worst),
      zoomLongTasks: zoomLong.join(' ') || 'none',
    })
  })
}
