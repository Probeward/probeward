/**
 * What a screenshot case needs around its sensor: a group with short intervals, a device, a
 * credential, and the words that must not appear in the pictures.
 *
 * The WinRM lab is described only by the environment variables the Rust live tests use
 * (`PROBEWARD_TEST_WINRM_HOST`, `_USER`, `_PASSWORD`). Their values are used in memory and
 * never written anywhere. `PROBEWARD_TEST_WINRM_HIDE` is an optional comma-separated list of
 * further names that would give the machine away, such as its host name.
 *
 * The vSphere lab is the same: `PROBEWARD_TEST_VSPHERE_HOST`, `_USER` and `_PASSWORD`, and a
 * `PROBEWARD_TEST_VSPHERE_HIDE` list whose entries are `name` or `name=shown instead`, for the
 * host name and the machines' names. `PROBEWARD_TEST_VSPHERE_VM` names the powered-on machine
 * to photograph and `PROBEWARD_TEST_VSPHERE_DATASTORE` the datastore.
 */
import type { APIRequestContext } from '@playwright/test'
import { readState } from './harness'
import type { TargetName } from './sensor-shots'
import { CSRF, treeOf } from './runtime'

export interface LocalTargets {
  httpPort: number
  tcpPort: number
}

/** Text that must not be visible, and what to show instead. */
export interface Hide {
  /** Source of a case-insensitive regular expression. */
  pattern: string
  replacement: string
}

export interface Target {
  /** Why the target cannot be used here, or null when it can. */
  unavailable(): string | null
  group: string
  intervalSecs: number
  timeoutSecs: number
  device(): { name: string; address: string }
  /** Parameters every sensor on this target gets. */
  sensorParams(): Record<string, unknown>
  /** A credential to create and set on the group, if the target needs one. */
  credential(): Record<string, unknown> | null
  /** The node setting that holds the credential, and what the credential is called. */
  credentialSetting?: { key: string; name: string }
  hide(): Hide[]
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

/** Accounts every Windows machine has; their names are not worth hiding on their own. */
const BUILT_IN_ACCOUNTS = new Set(['administrator', 'admin', 'guest'])

function winrmHost(): { host: string; port: number | null } {
  const raw = process.env.PROBEWARD_TEST_WINRM_HOST ?? ''
  const m = /^(.*):(\d+)$/.exec(raw)
  return m ? { host: m[1]!, port: Number(m[2]) } : { host: raw, port: null }
}

/** `DOMAIN\user`, `user@realm` or `user`, split into the words to hide. */
function winrmAccount(): { user: string; domain: string | null } {
  const raw = process.env.PROBEWARD_TEST_WINRM_USER ?? ''
  const slash = raw.indexOf('\\')
  if (slash >= 0) return { user: raw.slice(slash + 1), domain: raw.slice(0, slash) }
  const at = raw.indexOf('@')
  if (at >= 0) return { user: raw.slice(0, at), domain: raw.slice(at + 1).split('.')[0]! }
  return { user: raw, domain: null }
}

/** Accounts every ESXi host has. */
const VSPHERE_BUILT_IN = new Set(['root', 'administrator'])

/** The `name` and `name=shown instead` entries of PROBEWARD_TEST_VSPHERE_HIDE. */
function vsphereHidden(): { name: string; shown: string }[] {
  return (process.env.PROBEWARD_TEST_VSPHERE_HIDE ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map((entry) => {
      const eq = entry.indexOf('=')
      return eq > 0
        ? { name: entry.slice(0, eq).trim(), shown: entry.slice(eq + 1).trim() }
        : { name: entry, shown: 'vsphere-host' }
    })
}

export const TARGETS: Record<TargetName, Target> = {
  none: {
    unavailable: () => null,
    group: 'Sensor examples',
    intervalSecs: 3,
    timeoutSecs: 2,
    device: () => ({ name: 'Web server', address: '127.0.0.1' }),
    sensorParams: () => ({}),
    credential: () => null,
    hide: () => [],
  },
  winrm: {
    unavailable() {
      const missing = ['HOST', 'USER', 'PASSWORD'].filter(
        (k) => !process.env[`PROBEWARD_TEST_WINRM_${k}`],
      )
      return missing.length
        ? `the WinRM lab is not configured (PROBEWARD_TEST_WINRM_${missing.join(', _')} not set)`
        : null
    },
    group: 'Windows servers',
    // Long enough for a WinRM poll of the slower kinds, short enough to keep the run quick.
    intervalSecs: 10,
    timeoutSecs: 8,
    device: () => ({ name: 'Windows server', address: winrmHost().host }),
    sensorParams: () => {
      const { port } = winrmHost()
      return port && port !== 5985 ? { port } : {}
    },
    credential: () => ({
      kind: 'windows',
      username: process.env.PROBEWARD_TEST_WINRM_USER!,
      password: process.env.PROBEWARD_TEST_WINRM_PASSWORD!,
    }),
    credentialSetting: { key: 'windows_credential', name: 'Windows monitoring account' },
    hide() {
      const { host } = winrmHost()
      const { user, domain } = winrmAccount()
      const names = (process.env.PROBEWARD_TEST_WINRM_HIDE ?? '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
      // Whole words only, so a name that is also an ordinary word does not rewrite the
      // product's own text. A name also hides when followed by DNS labels (`host.example.local`).
      const word = (w: string) => `(?<![\\w-])${escape(w)}(?![\\w-])`
      const dns = (w: string) => `(?<![\\w-])${escape(w)}(?:\\.[a-z0-9-]+)*(?![\\w-])`
      // A built-in account name identifies nobody and is also a word the interface uses
      // ("only administrators can attach"), so it is hidden only where it carries the domain.
      const builtIn = BUILT_IN_ACCOUNTS.has(user.toLowerCase())
      return [
        ...(domain
          ? [{ pattern: `${escape(domain)}\\\\${escape(user)}`, replacement: 'EXAMPLE\\monitor' }]
          : []),
        ...names.map((n) => ({ pattern: dns(n), replacement: 'WINSERVER' })),
        ...(domain ? [{ pattern: dns(domain), replacement: 'EXAMPLE' }] : []),
        { pattern: `${escape(host)}(?!\\d)`, replacement: '192.0.2.10' },
        ...(builtIn ? [] : [{ pattern: word(user), replacement: 'monitor' }]),
      ]
    },
  },
  vsphere: {
    unavailable() {
      const missing = ['HOST', 'USER', 'PASSWORD'].filter(
        (k) => !process.env[`PROBEWARD_TEST_VSPHERE_${k}`],
      )
      return missing.length
        ? `the vSphere lab is not configured (PROBEWARD_TEST_VSPHERE_${missing.join(', _')} not set)`
        : null
    },
    group: 'VMware hosts',
    intervalSecs: 10,
    timeoutSecs: 8,
    device: () => ({ name: 'VMware host', address: process.env.PROBEWARD_TEST_VSPHERE_HOST! }),
    // ESXi installs a self-signed certificate.
    sensorParams: () => ({ verify_tls: false }),
    credential: () => ({
      kind: 'vsphere',
      username: process.env.PROBEWARD_TEST_VSPHERE_USER!,
      password: process.env.PROBEWARD_TEST_VSPHERE_PASSWORD!,
    }),
    credentialSetting: { key: 'vsphere_credential', name: 'vSphere monitoring account' },
    hide() {
      const host = process.env.PROBEWARD_TEST_VSPHERE_HOST ?? ''
      const user = process.env.PROBEWARD_TEST_VSPHERE_USER ?? ''
      const dns = (w: string) => `(?<![\\w-])${escape(w)}(?:\\.[a-z0-9-]+)*(?![\\w-])`
      const word = (w: string) => `(?<![\\w-])${escape(w)}(?![\\w-])`
      return [
        // Longest first, so `host.lab.example` goes before `host`.
        ...vsphereHidden()
          .sort((a, b) => b.name.length - a.name.length)
          .map((h) => ({ pattern: dns(h.name), replacement: h.shown })),
        { pattern: `${escape(host)}(?!\\d)`, replacement: '192.0.2.20' },
        ...(VSPHERE_BUILT_IN.has(user.toLowerCase())
          ? []
          : [{ pattern: word(user), replacement: 'monitor' }]),
      ]
    },
  },
}

/** The device of each target, made once per run together with its group and credential. */
const made = new Map<TargetName, string>()

export async function ensureTarget(req: APIRequestContext, name: TargetName): Promise<string> {
  const known = made.get(name)
  if (known) return known
  const t = TARGETS[name]
  const probe = (await treeOf(req)).probes[0]!
  const post = async (path: string, data: unknown, what: string) => {
    const r = await req.post(path, { headers: CSRF, data })
    // The credential call is the one that carries a secret, so its answer is left out of the error.
    if (!r.ok())
      throw new Error(
        `${what}: HTTP ${r.status()}${what === 'credential' ? '' : ` ${await r.text()}`}`,
      )
    return (await r.json()) as { id: string }
  }
  const group = await post(
    '/api/v1/groups',
    { parent: { type: 'probe', id: probe.id }, name: t.group },
    'group',
  )
  const settings: Record<string, unknown> = {
    interval_secs: t.intervalSecs,
    timeout_secs: t.timeoutSecs,
    failure_count: 2,
    repeat_interval_secs: 0,
  }
  const credential = t.credential()
  if (credential && t.credentialSetting) {
    const c = await post(
      '/api/v1/credentials',
      { name: t.credentialSetting.name, credential },
      'credential',
    )
    settings[t.credentialSetting.key] = c.id
  }
  const created = (await treeOf(req)).groups.find((g) => g.id === group.id)!
  const patch = await req.patch(`/api/v1/nodes/group/${group.id}/settings`, {
    headers: CSRF,
    data: { settings, version: created.version },
  })
  if (!patch.ok()) throw new Error(`group settings: HTTP ${patch.status()}`)
  const device = await post(
    '/api/v1/devices',
    { parent: { type: 'group', id: group.id }, ...t.device() },
    'device',
  )
  made.set(name, device.id)
  return device.id
}

export function localTargets(): LocalTargets {
  const s = readState()
  return { httpPort: s.httpTargetPort, tcpPort: s.tcpTargetPort }
}
