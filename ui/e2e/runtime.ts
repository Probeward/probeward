/**
 * Helpers for the specs that run against the monitoring runtime: the webhook receiver and the
 * web target in the runner process, the mail catcher, TOTP codes, and checking payloads against
 * the published JSON Schema.
 */
import { createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, type APIRequestContext, type Page } from '@playwright/test'
import { readState, ROOT, type ReceivedHook } from './harness'

export const CSRF = { 'X-Probeward-CSRF': '1' }

/** Names shared by the runtime specs, which build on each other's data in file order. */
export const NAMES = {
  group: 'Local services',
  device: '127.0.0.1',
  http: 'Web front',
  webhook: 'On-call webhook',
  email: 'On-call email',
  operator: 'olga',
  operatorName: 'Olga Operator',
  viewer: 'victor',
  password: 'a long enough password 42',
  signingKey: 'e2e-signing-key-not-a-real-secret',
} as const

// Receiver and target ------------------------------------------------------------------------

export async function hooks(name: string): Promise<ReceivedHook[]> {
  const r = await fetch(`${readState().control}/_hooks?name=${encodeURIComponent(name)}`)
  return (await r.json()) as ReceivedHook[]
}

export function hookUrl(name: string): string {
  return `${readState().hooks}/${encodeURIComponent(name)}`
}

/** The parsed bodies received under `name` with the given event type. */
export async function events(name: string, type: string): Promise<Record<string, unknown>[]> {
  return (await hooks(name))
    .map((h) => JSON.parse(h.body) as Record<string, unknown>)
    .filter((b) => b.event_type === type)
}

export async function stopWebTarget(): Promise<void> {
  expect((await fetch(`${readState().control}/_target/stop`, { method: 'POST' })).ok).toBe(true)
}

export async function startWebTarget(): Promise<void> {
  expect((await fetch(`${readState().control}/_target/start`, { method: 'POST' })).ok).toBe(true)
}

/** Checks the signature header the way docs/webhook.md tells a receiver to. */
export function signatureValid(h: ReceivedHook, key: string): boolean {
  const m = /^t=(\d+),v1=([0-9a-f]+)$/.exec(h.headers['x-probeward-signature'] ?? '')
  if (!m) return false
  const mac = createHmac('sha256', key).update(`${m[1]}.${h.body}`).digest('hex')
  return mac === m[2]
}

// Mail ---------------------------------------------------------------------------------------

interface MailSummary {
  ID: string
  Subject: string
  To: { Address: string }[]
}

export async function mailTo(address: string): Promise<MailSummary[]> {
  const r = await fetch(
    `${readState().mailpitApi}/api/v1/search?query=${encodeURIComponent(`to:"${address}"`)}`,
  )
  if (!r.ok) throw new Error(`the mail catcher answered ${r.status}`)
  const body = (await r.json()) as { messages: MailSummary[] | null }
  return body.messages ?? []
}

export async function mailText(id: string): Promise<string> {
  const r = await fetch(`${readState().mailpitApi}/api/v1/message/${id}`)
  const body = (await r.json()) as { Text: string }
  return body.Text
}

// TOTP (RFC 6238, SHA-1, six digits, 30 s) ---------------------------------------------------

function base32(s: string): Buffer {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  let bits = ''
  for (const c of s.replace(/=+$/, '').toUpperCase()) {
    const v = alphabet.indexOf(c)
    if (v < 0) throw new Error('not base32')
    bits += v.toString(2).padStart(5, '0')
  }
  const bytes: number[] = []
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2))
  return Buffer.from(bytes)
}

/** The code for the current 30-second step plus `offset` steps. */
export function totp(secret: string, offset = 0): string {
  const counter = Math.floor(Date.now() / 1000 / 30) + offset
  const msg = Buffer.alloc(8)
  msg.writeBigUInt64BE(BigInt(counter))
  const mac = createHmac('sha1', base32(secret)).update(msg).digest()
  const o = mac[mac.length - 1]! & 0x0f
  const n = (mac.readUInt32BE(o) & 0x7fffffff) % 1_000_000
  return String(n).padStart(6, '0')
}

// JSON Schema --------------------------------------------------------------------------------

type Schema = Record<string, unknown> | boolean

/**
 * A validator for the keywords docs/webhook-payload.schema.json uses (draft 2020-12): type,
 * $ref into $defs, properties, required, additionalProperties, items, const, enum, minimum,
 * minLength, format (date-time, uuid, uri), allOf, anyOf, oneOf, not, if/then/else. It fails
 * loudly on a keyword it does not know, so the schema cannot outgrow it unnoticed.
 */
export function validate(value: unknown, root: Record<string, unknown>): string[] {
  const errors: string[] = []
  const KNOWN = new Set([
    '$schema',
    '$id',
    '$defs',
    '$ref',
    'title',
    'description',
    'examples',
    'type',
    'properties',
    'required',
    'additionalProperties',
    'items',
    'const',
    'enum',
    'minimum',
    'minLength',
    'format',
    'allOf',
    'anyOf',
    'oneOf',
    'not',
    'if',
    'then',
    'else',
  ])
  const typeOf = (v: unknown): string =>
    v === null
      ? 'null'
      : Array.isArray(v)
        ? 'array'
        : typeof v === 'number'
          ? Number.isInteger(v)
            ? 'integer'
            : 'number'
          : typeof v
  const typeMatches = (v: unknown, t: string) =>
    typeOf(v) === t || (t === 'number' && typeOf(v) === 'integer')

  function check(v: unknown, s: Schema, path: string, out: string[]): void {
    if (s === true) return
    if (s === false) {
      out.push(`${path}: no value is allowed here`)
      return
    }
    for (const k of Object.keys(s)) if (!KNOWN.has(k)) throw new Error(`unsupported keyword ${k}`)
    if (typeof s.$ref === 'string') {
      const m = /^#\/\$defs\/(.+)$/.exec(s.$ref)
      if (!m) throw new Error(`unsupported $ref ${s.$ref}`)
      const defs = root.$defs as Record<string, Schema>
      check(v, defs[m[1]!]!, path, out)
    }
    if (s.type !== undefined) {
      const types = Array.isArray(s.type) ? (s.type as string[]) : [s.type as string]
      if (!types.some((t) => typeMatches(v, t))) {
        out.push(`${path}: is ${typeOf(v)}, wants ${types.join(' or ')}`)
        return
      }
    }
    if ('const' in s && JSON.stringify(v) !== JSON.stringify(s.const))
      out.push(`${path}: must be ${JSON.stringify(s.const)}`)
    if (Array.isArray(s.enum) && !s.enum.some((e) => JSON.stringify(e) === JSON.stringify(v)))
      out.push(`${path}: ${JSON.stringify(v)} is not one of ${JSON.stringify(s.enum)}`)
    if (typeof s.minimum === 'number' && typeof v === 'number' && v < s.minimum)
      out.push(`${path}: below ${s.minimum}`)
    if (typeof s.minLength === 'number' && typeof v === 'string' && v.length < s.minLength)
      out.push(`${path}: shorter than ${s.minLength}`)
    if (typeof s.format === 'string' && typeof v === 'string') {
      const ok =
        s.format === 'date-time'
          ? !Number.isNaN(Date.parse(v)) && /T/.test(v)
          : s.format === 'uuid'
            ? /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v)
            : s.format === 'uri'
              ? URL.canParse(v)
              : true
      if (!ok) out.push(`${path}: not a valid ${s.format}`)
    }
    if (typeOf(v) === 'object') {
      const o = v as Record<string, unknown>
      const props = (s.properties ?? {}) as Record<string, Schema>
      for (const r of (s.required ?? []) as string[])
        if (!(r in o)) out.push(`${path}: missing ${r}`)
      for (const [k, val] of Object.entries(o)) {
        if (k in props) check(val, props[k]!, `${path}.${k}`, out)
        else if (s.additionalProperties !== undefined)
          check(val, s.additionalProperties as Schema, `${path}.${k}`, out)
      }
    }
    if (Array.isArray(v) && s.items !== undefined)
      v.forEach((x, i) => check(x, s.items as Schema, `${path}[${i}]`, out))
    if (Array.isArray(s.allOf)) for (const sub of s.allOf as Schema[]) check(v, sub, path, out)
    const passes = (sub: Schema) => {
      const e: string[] = []
      check(v, sub, path, e)
      return e.length === 0
    }
    if (Array.isArray(s.anyOf) && !(s.anyOf as Schema[]).some(passes))
      out.push(`${path}: matches none of anyOf`)
    if (Array.isArray(s.oneOf) && (s.oneOf as Schema[]).filter(passes).length !== 1)
      out.push(`${path}: must match exactly one of oneOf`)
    if (s.not !== undefined && passes(s.not as Schema)) out.push(`${path}: matches not`)
    if (s.if !== undefined) {
      if (passes(s.if as Schema)) {
        if (s.then !== undefined) check(v, s.then as Schema, path, out)
      } else if (s.else !== undefined) check(v, s.else as Schema, path, out)
    }
  }
  check(value, root, '$', errors)
  return errors
}

export function payloadSchema(): Record<string, unknown> {
  return JSON.parse(
    readFileSync(join(ROOT, 'docs', 'webhook-payload.schema.json'), 'utf8'),
  ) as Record<string, unknown>
}

// API shortcuts for setting up what the UI part of a test is not about ------------------------

export async function treeOf(req: APIRequestContext): Promise<{
  probes: { id: string; name: string }[]
  groups: { id: string; name: string; version: number }[]
  devices: { id: string; name: string; address: string; version: number }[]
  sensors: { id: string; name: string; device_id: string; kind: string; version: number }[]
}> {
  const r = await req.get('/api/v1/tree')
  expect(r.ok()).toBe(true)
  return (await r.json()) as never
}

export async function sensorNamed(req: APIRequestContext, name: string) {
  const s = (await treeOf(req)).sensors.find((x) => x.name === name)
  if (!s) throw new Error(`no sensor named ${name}`)
  return s
}

/** A sensor's live status, as the API reports it. */
export async function statusOf(page: Page, sensorId: string) {
  const r = await page.request.get(`/api/v1/sensors/${sensorId}`)
  expect(r.ok()).toBe(true)
  return ((await r.json()) as { status: Record<string, unknown> | null }).status
}
