import { fileURLToPath, URL } from 'node:url'

import tailwindcss from '@tailwindcss/vite'
import vue from '@vitejs/plugin-vue'
// vitest/config re-exports Vite's defineConfig with the `test` block typed.
import { defineConfig } from 'vitest/config'
import { demoServer } from './dev/demoServer.ts'

// The UI is same-origin with the API: the browser only talks to its own origin and the session
// cookie is set on it. In development the Vite server proxies /api to a running core; in
// production the core serves ui/dist itself. In the demo mode (`pnpm dev:demo`) nothing is
// proxied: the API is answered from a made-up estate, see dev/demoServer.ts.
const backend = process.env.PROBEWARD_DEV_BACKEND ?? 'http://127.0.0.1:8080'

export default defineConfig(({ mode }) => ({
  plugins: [vue(), tailwindcss(), demoServer()],
  resolve: {
    alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) },
  },
  build: {
    outDir: 'dist',
    // The core sends `font-src 'self'`: a font inlined as a data: URI would be blocked.
    assetsInlineLimit: 0,
    sourcemap: false,
    chunkSizeWarningLimit: 700,
  },
  server: {
    port: 5173,
    proxy:
      mode === 'demo'
        ? undefined
        : {
            '/api': { target: backend, changeOrigin: false },
            '/healthz': backend,
          },
  },
  test: {
    environment: 'happy-dom',
    include: ['src/**/*.test.ts'],
    setupFiles: ['src/test-setup.ts'],
  },
}))
