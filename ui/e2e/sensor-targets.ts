/**
 * What a screenshot case needs around its sensor: a group with short intervals, a device, a
 * credential, and the words that must not appear in the pictures.
 *
 * The WinRM lab is described only by the environment variables the Rust live tests use
 * (`PROBEWARD_TEST_WINRM_HOST`, `_USER`, `_PASSWORD`). Their values are used in memory and
 * never written anywhere. `PROBEWARD_TEST_WINRM_HIDE` is an optional comma-separated list of
 * further names that would give the machine away, such as its host name.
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
  /** The group setting that holds `credential`. The Windows credential when left out. */
  credentialSetting?: string
  /** Further credentials for a target several kinds of sensor use: a name, the setting and the value. */
  moreCredentials?(): { name: string; setting: string; credential: Record<string, unknown> }[]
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
  // The lab's protocol server: mail, FTP and SFTP. Everything comes from the environment the Rust
  // live tests use (`PROBEWARD_TEST_MAIL_*`, `PROBEWARD_TEST_SFTP_*`).
  svc1: {
    unavailable() {
      const missing = [
        'MAIL_HOST',
        'MAIL_USER',
        'MAIL_PASSWORD',
        'MAIL_ADDRESS',
        'SFTP_USER',
        'SFTP_PASSWORD',
      ].filter((k) => !process.env[`PROBEWARD_TEST_${k}`])
      return missing.length
        ? `the protocol lab server is not configured (PROBEWARD_TEST_${missing.join(', _')} not set)`
        : null
    },
    group: 'Mail and file servers',
    // A mail round trip takes a second or two, the rest less.
    intervalSecs: 10,
    timeoutSecs: 8,
    device: () => ({
      name: 'Mail and file server',
      address: process.env.PROBEWARD_TEST_MAIL_HOST ?? '',
    }),
    sensorParams: () => ({}),
    credential: () => ({
      kind: 'login',
      username: process.env.PROBEWARD_TEST_MAIL_USER!,
      password: process.env.PROBEWARD_TEST_MAIL_PASSWORD!,
    }),
    credentialSetting: 'login_credential',
    moreCredentials: () => [
      {
        name: 'SFTP account',
        setting: 'ssh_credential',
        credential: {
          kind: 'ssh_password',
          username: process.env.PROBEWARD_TEST_SFTP_USER!,
          password: process.env.PROBEWARD_TEST_SFTP_PASSWORD!,
        },
      },
    ],
    hide() {
      const word = (w: string) => `(?<![\\w-])${escape(w)}(?![\\w-])`
      const address = process.env.PROBEWARD_TEST_MAIL_ADDRESS ?? ''
      const host = process.env.PROBEWARD_TEST_MAIL_HOST ?? ''
      const name = process.env.PROBEWARD_TEST_MAIL_NAME ?? ''
      // The host name, its domain, and each label that is not an ordinary short word, so that
      // `svc1`, `pwlab` and `pwlab.test` are gone wherever they are written; then the accounts.
      const labels = name.split('.').filter((l) => l.length > 4 || /\d/.test(l))
      const names = [
        name,
        name.split('.').slice(1).join('.'),
        ...labels,
        process.env.PROBEWARD_TEST_MAIL_USER ?? '',
        process.env.PROBEWARD_TEST_SFTP_USER ?? '',
      ].filter(Boolean)
      const unique = [...new Set(names)].sort((a, b) => b.length - a.length)
      return [
        ...(address ? [{ pattern: escape(address), replacement: 'monitor@example.org' }] : []),
        ...unique.map((n) => ({ pattern: word(n), replacement: 'mailhost' })),
        ...(host ? [{ pattern: `${escape(host)}(?!\\d)`, replacement: '192.0.2.30' }] : []),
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
  if (credential) {
    const c = await post(
      '/api/v1/credentials',
      { name: t.credentialSetting ? 'Login account' : 'Windows monitoring account', credential },
      'credential',
    )
    settings[t.credentialSetting ?? 'windows_credential'] = c.id
  }
  for (const more of t.moreCredentials?.() ?? []) {
    const c = await post(
      '/api/v1/credentials',
      { name: more.name, credential: more.credential },
      'credential',
    )
    settings[more.setting] = c.id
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
