/**
 * Starts and stops the real stack for the browser tests.
 *
 * Two servers run from the same build, each on a fresh PostgreSQL database:
 *
 * - `static` serves the API without the monitoring runtime. The smoke specs (01 to 07) use it:
 *   they check what the UI says when nothing polls, and write statuses into the database
 *   themselves.
 * - `runtime` is the whole product: the engine polls real local targets, incidents open and
 *   close, and notifications reach a local webhook receiver and the development mail catcher.
 *   The scenario specs (1x) and the screenshots use it.
 *
 * The receiver and the targets live in the Playwright runner process and are driven by the
 * tests over a small HTTP control interface, so a test can stop the web target and read back
 * exactly which webhooks arrived.
 */
import { execFileSync, spawn } from 'node:child_process'
import {
  closeSync,
  existsSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { createServer as createHttpServer, type Server } from 'node:http'
import { createServer, type Server as NetServer, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

export const UI_DIR = resolve(import.meta.dirname, '..')
export const ROOT = resolve(UI_DIR, '..')
export const STATE_FILE = join(UI_DIR, '.e2e-state.json')

export type ServerName = 'static' | 'runtime'

export interface ServerState {
  baseURL: string
  databaseUrl: string
  databaseName: string
  pid: number
  log: string
}

export interface E2eState {
  /** The static server's address and database, for the smoke specs. */
  baseURL: string
  databaseUrl: string
  adminUrl: string
  servers: Record<ServerName, ServerState>
  dir: string
  /** Distinguishes this run's mail and webhook paths from any earlier run's. */
  runId: string
  /** The control interface of the receiver and targets in the runner process. */
  control: string
  /** Base URL webhooks are posted to: `${hooks}/<name>`. */
  hooks: string
  httpTargetPort: number
  tcpTargetPort: number
  /** Where the runtime server's SNMP trap and syslog receivers listen (loopback, unprivileged). */
  trapPort: number
  syslogPort: number
  /** Where its NetFlow/IPFIX and sFlow collectors listen (loopback, UDP). */
  flowPort: number
  sflowPort: number
  mailpitApi: string
  smtpHost: string
  smtpPort: number
}

const ADMIN_URL =
  process.env.PROBEWARD_E2E_ADMIN_URL ?? 'postgres://probeward:probeward@127.0.0.1:54329/probeward'
const MAILPIT_API = process.env.PROBEWARD_E2E_MAILPIT_API ?? 'http://127.0.0.1:54326'
const SMTP_PORT = Number(process.env.PROBEWARD_E2E_SMTP_PORT ?? 54325)

export const ADMIN_USER = 'admin'
export const ADMIN_PASSWORD = 'correct horse battery staple'

function freePort(): Promise<number> {
  return new Promise((ok, fail) => {
    const s = createServer()
    s.once('error', fail)
    s.listen(0, '127.0.0.1', () => {
      const port = (s.address() as { port: number }).port
      s.close(() => ok(port))
    })
  })
}

function listen(server: Server | NetServer, port: number): Promise<void> {
  return new Promise((ok, fail) => {
    server.once('error', fail)
    server.listen(port, '127.0.0.1', () => {
      server.off('error', fail)
      ok()
    })
  })
}

export function psql(url: string, sql: string): string {
  return execFileSync('psql', [url, '-v', 'ON_ERROR_STOP=1', '-q', '-t', '-A', '-c', sql], {
    encoding: 'utf8',
  }).trim()
}

function withDatabase(url: string, name: string): string {
  const u = new URL(url)
  u.pathname = `/${name}`
  return u.toString()
}

async function waitFor(url: string, ms: number): Promise<void> {
  const until = Date.now() + ms
  let last = ''
  while (Date.now() < until) {
    try {
      const r = await fetch(url)
      if (r.ok) return
      last = `HTTP ${r.status}`
    } catch (e) {
      last = String(e)
    }
    await new Promise((r) => setTimeout(r, 250))
  }
  throw new Error(`${url} did not come up: ${last}`)
}

async function startServer(
  dir: string,
  label: ServerName,
  env: Record<string, string>,
): Promise<ServerState> {
  const name = `ui_e2e_${label}_${Math.random().toString(36).slice(2, 10)}`
  psql(ADMIN_URL, `create database ${name}`)
  const databaseUrl = withDatabase(ADMIN_URL, name)
  const port = await freePort()
  const logPath = join(dir, `${label}.log`)
  const log = openSync(logPath, 'a')
  const child = spawn(join(ROOT, 'target', 'debug', 'probeward'), [], {
    cwd: ROOT,
    detached: true,
    stdio: ['ignore', log, log],
    env: {
      ...process.env,
      PROBEWARD_DATABASE_URL: databaseUrl,
      PROBEWARD_LISTEN: `127.0.0.1:${port}`,
      PROBEWARD_VAULT_KEY_FILE: join(dir, `${label}-vault.key`),
      PROBEWARD_LOG: process.env.E2E_LOG ?? 'info',
      ...env,
    },
  })
  child.unref()
  closeSync(log)
  const baseURL = `http://127.0.0.1:${port}`
  try {
    await waitFor(`${baseURL}/healthz`, 60_000)
  } catch (e) {
    if (child.pid) process.kill(-child.pid, 'SIGTERM')
    psql(ADMIN_URL, `drop database if exists ${name} with (force)`)
    throw e
  }
  return { baseURL, databaseUrl, databaseName: name, pid: child.pid ?? 0, log: logPath }
}

// The receiver and the targets ---------------------------------------------------------------

export interface ReceivedHook {
  name: string
  at: string
  headers: Record<string, string>
  body: string
}

/** Ports discovery knows a template for and that need no privileges; the first free one is used. */
const WELL_KNOWN_UNPRIVILEGED = [6379, 1433, 3389, 5432, 3306]

async function tcpTarget(): Promise<{ server: NetServer; port: number }> {
  for (const port of WELL_KNOWN_UNPRIVILEGED) {
    const server = createServer((s) => s.end())
    try {
      await listen(server, port)
      return { server, port }
    } catch {
      server.close()
    }
  }
  throw new Error(
    `ports ${WELL_KNOWN_UNPRIVILEGED.join(', ')} are all taken on 127.0.0.1; free one for the TCP target`,
  )
}

export interface Rig {
  close(): Promise<void>
  control: string
  hooks: string
  httpTargetPort: number
  tcpTargetPort: number
}

/** The webhook receiver, a web target that can be stopped and started, and a TCP target. */
export async function startRig(): Promise<Rig> {
  const received: ReceivedHook[] = []
  const httpTargetPort = await freePort()
  let sockets = new Set<Socket>()
  let target: Server | null = null

  async function startTarget() {
    if (target) return
    const s = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end('ok\n')
    })
    s.on('connection', (c) => {
      sockets.add(c)
      c.on('close', () => sockets.delete(c))
    })
    await listen(s, httpTargetPort)
    target = s
  }
  async function stopTarget() {
    const s = target
    if (!s) return
    target = null
    await new Promise<void>((ok) => {
      s.close(() => ok())
      for (const c of sockets) c.destroy()
      sockets = new Set()
    })
  }
  await startTarget()
  const tcp = await tcpTarget()

  const control = createHttpServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const reply = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      void (async () => {
        if (req.method === 'POST' && url.pathname.startsWith('/hook/')) {
          const headers: Record<string, string> = {}
          for (const [k, v] of Object.entries(req.headers)) headers[k] = String(v)
          received.push({
            name: decodeURIComponent(url.pathname.slice('/hook/'.length)),
            at: new Date().toISOString(),
            headers,
            body: Buffer.concat(chunks).toString('utf8'),
          })
          return reply(200, { ok: true })
        }
        if (req.method === 'GET' && url.pathname === '/_hooks') {
          const name = url.searchParams.get('name')
          return reply(
            200,
            received.filter((h) => !name || h.name === name),
          )
        }
        if (req.method === 'POST' && url.pathname === '/_target/stop') {
          await stopTarget()
          return reply(200, { running: false })
        }
        if (req.method === 'POST' && url.pathname === '/_target/start') {
          await startTarget()
          return reply(200, { running: true })
        }
        reply(404, { error: 'unknown control call' })
      })().catch((e: unknown) => reply(500, { error: String(e) }))
    })
  })
  const controlPort = await freePort()
  await listen(control, controlPort)
  const base = `http://127.0.0.1:${controlPort}`
  return {
    control: base,
    hooks: `${base}/hook`,
    httpTargetPort,
    tcpTargetPort: tcp.port,
    async close() {
      await stopTarget()
      await new Promise<void>((ok) => tcp.server.close(() => ok()))
      await new Promise<void>((ok) => control.close(() => ok()))
    },
  }
}

// The run ----------------------------------------------------------------------------------------

export async function start(rig: Rig): Promise<E2eState> {
  const dir = mkdtempSync(join(tmpdir(), 'probeward-e2e-'))
  if (!process.env.E2E_SKIP_BUILD) {
    execFileSync('pnpm', ['build'], { cwd: UI_DIR, stdio: 'inherit' })
  }
  // The UI build is embedded when the server is compiled (release) or read from ui/dist at run
  // time (debug); building first covers both.
  execFileSync('cargo', ['build', '-q', '-p', 'probeward-server'], { cwd: ROOT, stdio: 'inherit' })

  const servers = {} as Record<ServerName, ServerState>
  const trapPort = await freePort()
  const syslogPort = await freePort()
  const flowPort = await freePort()
  const sflowPort = await freePort()
  try {
    servers.static = await startServer(dir, 'static', { PROBEWARD_NO_RUNTIME: '1' })
    // Three attempts keep a failing delivery's story short enough to watch.
    servers.runtime = await startServer(dir, 'runtime', {
      PROBEWARD_DELIVERY_MAX_ATTEMPTS: '3',
      // The receivers' ports are privileged by default; the pictures of the trap and syslog sensors
      // send to these.
      PROBEWARD_TRAP_LISTEN: `127.0.0.1:${trapPort}`,
      PROBEWARD_SYSLOG_LISTEN: `127.0.0.1:${syslogPort}`,
      // The pictures of the flow sensors send to these, and a short interval lets a few seconds of
      // traffic make a picture.
      PROBEWARD_FLOW_LISTEN: `127.0.0.1:${flowPort}`,
      PROBEWARD_SFLOW_LISTEN: `127.0.0.1:${sflowPort}`,
      PROBEWARD_FLOW_INTERVAL_SECS: '5',
    })
  } catch (e) {
    for (const s of Object.values(servers)) stopServer(s)
    rmSync(dir, { recursive: true, force: true })
    throw e
  }
  const state: E2eState = {
    baseURL: servers.static.baseURL,
    databaseUrl: servers.static.databaseUrl,
    adminUrl: ADMIN_URL,
    servers,
    dir,
    runId: Math.random().toString(36).slice(2, 10),
    control: rig.control,
    hooks: rig.hooks,
    httpTargetPort: rig.httpTargetPort,
    tcpTargetPort: rig.tcpTargetPort,
    trapPort,
    syslogPort,
    flowPort,
    sflowPort,
    mailpitApi: MAILPIT_API,
    smtpHost: '127.0.0.1',
    smtpPort: SMTP_PORT,
  }
  writeFileSync(STATE_FILE, JSON.stringify(state))
  return state
}

export function readState(): E2eState {
  return JSON.parse(readFileSync(STATE_FILE, 'utf8')) as E2eState
}

function stopServer(s: ServerState): void {
  try {
    if (s.pid) process.kill(-s.pid, 'SIGTERM')
  } catch {
    /* already gone */
  }
  try {
    psql(ADMIN_URL, `drop database if exists ${s.databaseName} with (force)`)
  } catch (e) {
    console.error('could not drop the scratch database', e)
  }
}

export function stop(): void {
  if (!existsSync(STATE_FILE)) return
  const s = readState()
  for (const server of Object.values(s.servers)) stopServer(server)
  if (process.env.E2E_KEEP_LOGS) console.log(`server logs kept in ${s.dir}`)
  else rmSync(s.dir, { recursive: true, force: true })
  rmSync(STATE_FILE, { force: true })
}
