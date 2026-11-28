import { defineConfig } from '@playwright/test'

// Development only: how the tree page's sunburst copes with large estates. Not part of the
// suite; it runs against a server that is already up and measures, it does not judge.
//
//   PERF_BASE_URL=http://127.0.0.1:8080 PERF_USER=admin PERF_PASSWORD=... \
//     pnpm exec playwright test -c e2e/perf/playwright.config.ts
//
// The tree and the event stream are answered by the test with generated data, so the server's
// own content does not matter; it is there for the session, the shell and the static files.
export default defineConfig({
  testDir: '.',
  testMatch: /.*\.perf\.ts$/,
  workers: 1,
  timeout: 600_000,
  reporter: [['list']],
  use: {
    baseURL: process.env.PERF_BASE_URL ?? 'http://127.0.0.1:8080',
    viewport: { width: 1366, height: 768 },
    browserName: 'chromium',
  },
  outputDir: '../../test-results/perf',
})
