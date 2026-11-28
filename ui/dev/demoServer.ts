/**
 * The demo mode of the development server (`pnpm dev:demo`): the API is answered from the
 * made-up estate in src/lib/demoEstate.ts instead of a running core, and the live stream plays
 * a change every few seconds. Nothing here reaches a build: the plugin applies only to
 * `vite serve` in the `demo` mode, and the estate is imported by this file alone.
 */
import type { ServerResponse } from 'node:http'
import type { Plugin } from 'vite'
import { demoAnswer, demoChanges, demoEstate } from '../src/lib/demoEstate.ts'

/** How often the live stream plays the next change. */
const CHANGE_EVERY_MS = 4000

export function demoServer(): Plugin {
  let enabled = false
  return {
    name: 'probeward-demo-estate',
    config(_config, env) {
      if (env.mode === 'demo' && env.command === 'build')
        throw new Error('The demo mode is for the development server only, never for a build.')
      enabled = env.mode === 'demo' && env.command === 'serve'
    },
    configureServer(server) {
      if (!enabled) return
      const estate = demoEstate(new Date())
      const next = demoChanges(estate)
      const streams = new Set<ServerResponse>()
      const timer = setInterval(() => {
        if (streams.size === 0) return
        const { sensorId, status } = next()
        const data = JSON.stringify({ type: 'sensor_status_changed', sensor_id: sensorId, status })
        for (const res of streams) res.write(`event: sensor_status_changed\ndata: ${data}\n\n`)
      }, CHANGE_EVERY_MS)
      server.httpServer?.on('close', () => clearInterval(timer))

      server.middlewares.use((req, res, nextMiddleware) => {
        const url = req.url ?? ''
        if (!url.startsWith('/api/')) return nextMiddleware()
        if (url.startsWith('/api/v1/events')) {
          res.writeHead(200, {
            'content-type': 'text/event-stream',
            'cache-control': 'no-cache',
            connection: 'keep-alive',
          })
          res.write(': connected\n\n')
          streams.add(res)
          req.on('close', () => streams.delete(res))
          return
        }
        const answer = demoAnswer(estate, req.method ?? 'GET', url)
        res.statusCode = answer.status
        if (answer.body === null) return res.end()
        res.setHeader('content-type', 'application/json')
        res.end(JSON.stringify(answer.body))
      })
      server.config.logger.info('  Demo mode: the API is answered from the made-up demo estate.')
    },
  }
}
