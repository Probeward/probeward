import { defineConfig } from '@playwright/test'

// The base URLs are only known after the global setup has started the servers, so tests read
// them from the state file through the `baseURL` fixture override in e2e/fixtures.ts, by project.
export default defineConfig({
  testDir: './e2e',
  // One worker: each project's specs run in file order and build on each other's data, the way
  // an administrator's first hour does.
  workers: 1,
  fullyParallel: false,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: [['list']],
  globalSetup: './e2e/global-setup.ts',
  use: {
    viewport: { width: 1440, height: 900 },
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [
    // The UI without the monitoring runtime: forms, navigation, and what it says when nothing polls.
    { name: 'static', testMatch: /0\d-.*\.spec\.ts$/ },
    // The whole product against local targets, a webhook receiver and the mail catcher; the
    // screenshots (90, 91) come last. Sensor kinds that need a lab machine skip without one.
    { name: 'runtime', testMatch: /(1\d|9[01])-.*\.spec\.ts$/ },
  ],
  outputDir: 'test-results',
})
