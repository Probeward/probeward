import { execFileSync } from 'node:child_process'
import { join } from 'node:path'
import { ADMIN_PASSWORD, ADMIN_USER, psql, readState, ROOT } from './harness'
import { expect, login, test } from './fixtures'

test.describe.configure({ mode: 'serial' })

// Long-term graphs: 100 days of polls are written straight into the database, the rollup job is
// run with the same command an administrator would use, and the sensor page is checked at each
// range. The data has a fixed shape so the figures can be asserted:
//
//   - one poll every 30 minutes for 100 days,
//   - the rtt is a sawtooth between 10 and 40 ms (so min and max differ inside every bucket),
//   - one poll in 20 failed, one in 10 down.

let sensorId = ''

test.describe('long-term graphs', () => {
  test.beforeAll(() => {
    const db = readState().databaseUrl
    const tree = JSON.parse(
      execFileSync(
        'psql',
        [db, '-t', '-A', '-c', "select json_agg(id) from sensors where kind = 'ping'"],
        { encoding: 'utf8' },
      ).trim(),
    ) as string[]
    sensorId = tree[0]!
    // One partition per day for the span, plus today and tomorrow.
    psql(
      db,
      `do $$
       declare d date;
       begin
         for d in select generate_series(current_date - 100, current_date + 1, interval '1 day')::date loop
           execute format('create table if not exists scans_p%s partition of scans for values from (%L) to (%L)',
             to_char(d, 'YYYYMMDD'), d::timestamptz, (d + 1)::timestamptz);
         end loop;
       end $$`,
    )
    psql(db, `delete from scans where sensor_id = '${sensorId}'`)
    psql(
      db,
      `insert into channel_sets (keys) values (array['loss_pct','rtt_avg_ms']) on conflict do nothing`,
    )
    psql(
      db,
      `insert into scans (sensor_id, ts, outcome, health, duration_ms, channel_set, vals)
       select '${sensorId}', t,
              case when n % 20 = 7 then 1 else 0 end,
              case when n % 20 = 7 then null when n % 10 = 3 then 2 else 0 end,
              5,
              (select id from channel_sets where keys = array['loss_pct','rtt_avg_ms']),
              case when n % 20 = 7 then array[null, null]::float8[]
                   else array[0, 10 + (n % 7) * 5]::float8[] end
       from (select n, date_trunc('minute', now()) - (n * interval '30 minutes') as t
             from generate_series(1, 4800) as n) s`,
    )
    execFileSync(join(ROOT, 'target', 'debug', 'probeward'), ['admin', 'rollup'], {
      env: {
        ...process.env,
        PROBEWARD_DATABASE_URL: db,
        PROBEWARD_VAULT_KEY_FILE: join(readState().dir, 'rollup-unused.key'),
      },
      stdio: 'inherit',
    })
  })

  test('each range says which resolution served it, and shows the availability', async ({
    page,
  }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto(`/sensors/${sensorId}`)
    const graphs = page.getByTestId('graphs')
    await expect(graphs).toBeVisible()

    // Up to a day: raw polls.
    await expect(page.getByTestId('graph-resolution')).toContainText('raw polls')
    for (const [key, text] of [
      ['7d', '5-minute rollups'],
      ['30d', 'rollups'],
      ['90d', 'hourly rollups'],
      ['1y', 'hourly rollups'],
    ] as const) {
      await page.getByTestId(`range-${key}`).click()
      await expect(page.getByTestId('graph-resolution')).toContainText(text)
      await expect(page.getByTestId('graph-resolution')).toContainText('per point')
    }

    await expect(page.getByTestId('availability-value')).toHaveText(/^\d{2}\.\d{2} %$/)
    const text = await page.getByTestId('availability-value').innerText()
    const percent = Number.parseFloat(text)
    // Failed polls: n % 20 = 7 (5 %); down: n % 10 = 3 (10 %). They never coincide.
    expect(percent).toBeGreaterThan(84)
    expect(percent).toBeLessThan(86)
  })

  test('every chart shows the band, the average and the failed polls', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto(`/sensors/${sensorId}`)
    await page.getByTestId('range-7d').click()
    await expect(page.getByTestId('chart').first()).toBeVisible()
    const series = await page.request.get(
      `/api/v1/sensors/${sensorId}/series?from=${encodeURIComponent(
        new Date(Date.now() - 7 * 86_400_000).toISOString(),
      )}&to=${encodeURIComponent(new Date().toISOString())}&max_points=240`,
    )
    const body = (await series.json()) as {
      level: string
      bucket_secs: number
      channels: { key: string; points: { min: number; max: number; avg: number }[] }[]
      outcome_buckets: { failed: number }[]
    }
    expect(body.level).toBe('5m')
    const rtt = body.channels.find((c) => c.key === 'rtt_avg_ms')!
    expect(rtt.points.some((p) => p.max > p.min)).toBe(true)
    expect(body.outcome_buckets.some((b) => b.failed > 0)).toBe(true)
  })

  test('a custom range is drawn at the resolution it needs', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto(`/sensors/${sensorId}`)
    await page.getByTestId('range-custom').click()
    await expect(page.getByTestId('custom-range')).toBeVisible()
    const local = (d: Date) => {
      const p = (n: number) => String(n).padStart(2, '0')
      return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`
    }
    // Backwards: refused with a message, nothing requested.
    await page.getByTestId('custom-from').fill(local(new Date()))
    await page.getByTestId('custom-to').fill(local(new Date(Date.now() - 3600_000)))
    await page.getByTestId('custom-apply').click()
    await expect(page.getByTestId('custom-range').getByRole('alert')).toContainText(
      'end must be after the start',
    )
    // Sixty days ago for ten days.
    await page.getByTestId('custom-from').fill(local(new Date(Date.now() - 60 * 86_400_000)))
    await page.getByTestId('custom-to').fill(local(new Date(Date.now() - 50 * 86_400_000)))
    await page.getByTestId('custom-apply').click()
    await expect(page.getByTestId('graph-resolution')).toContainText('rollups')
    await expect(page.getByTestId('availability-value')).toHaveText(/^\d{2}\.\d{2} %$/)
  })

  test('the graphs and the range controls work in both themes', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto(`/sensors/${sensorId}`)
    await page.getByTestId('range-30d').click()
    const html = page.locator('html')
    for (let i = 0; i < 2; i++) {
      const dark = await html.evaluate((e) => e.classList.contains('dark'))
      await expect(page.getByTestId('chart').first()).toBeVisible()
      await expect(page.getByTestId('graph-resolution')).toBeVisible()
      await expect(page.getByTestId('availability-value')).toBeVisible()
      await expect(page.getByTestId('range-30d')).toHaveAttribute('aria-pressed', 'true')
      await page
        .getByRole('button', {
          name: dark ? 'Switch to the light theme' : 'Switch to the dark theme',
        })
        .click()
      await expect(html).toHaveClass(dark ? /^(?!.*\bdark\b)/ : /\bdark\b/)
    }
  })

  test('the system page shows disk use per level', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto('/settings/system')
    await expect(page.getByTestId('disk-level-raw')).toContainText('kept 30 days')
    await expect(page.getByTestId('disk-level-5m')).toContainText('kept 90 days')
    await expect(page.getByTestId('disk-level-5m')).toContainText('computed up to')
    await expect(page.getByTestId('disk-level-1h')).toContainText('kept 730 days')
  })

  test('the retention of each level is a setting', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto('/settings/global')
    await page.getByLabel('5-minute rollups (days)').fill('120')
    await page.getByRole('button', { name: 'Save retention' }).click()
    await expect(page.getByText('Retention saved.')).toBeVisible()
    await page.reload()
    await expect(page.getByLabel('5-minute rollups (days)')).toHaveValue('120')
    await page.getByLabel('5-minute rollups (days)').fill('90')
    await page.getByRole('button', { name: 'Save retention' }).click()
    await expect(page.getByText('Retention saved.')).toBeVisible()
  })
})
