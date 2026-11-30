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
  /** More credentials, each set on the group under the setting that kind of sensor reads. */
  extraCredentials?(): { setting: string; name: string; credential: Record<string, unknown> }[]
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

/** The lab's protocol services machine, from the variables the live Rust tests use. */
function netsvcHost(): string {
  return process.env.PROBEWARD_TEST_NETSVC_HOST ?? ''
}

function listVar(name: string): string[] {
  return (process.env[name] ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
}

/**
 * The parameters of each kind on the protocol services target. Everything that names the lab
 * comes from the environment: `PROBEWARD_TEST_LDAP_BASE` and `_USER` (the same ones the live
 * tests read), `PROBEWARD_TEST_RADIUS_USER`, and for DHCP `PROBEWARD_TEST_DHCP_VENDOR` with the
 * optional `_INTERFACE` and `_SERVER`.
 */
export function netsvcParams(
  kind: 'ldap' | 'radius' | 'ntp' | 'dhcp' | 'sip',
): Record<string, unknown> {
  const env = (n: string) => process.env[n] ?? ''
  switch (kind) {
    case 'ldap':
      return {
        security: 'starttls',
        base: `ou=people,${env('PROBEWARD_TEST_LDAP_BASE')}`,
        scope: 'one',
        filter: '(objectClass=inetOrgPerson)',
        attribute: 'uid',
        // The account the sensor binds as is among the people it finds.
        expected_value: /^uid=([^,]+)/.exec(env('PROBEWARD_TEST_LDAP_USER'))?.[1] ?? '',
        // The lab's certificate comes from its own authority, which the probe host does not trust.
        verify_tls: false,
      }
    case 'radius':
      return { method: 'pap', expected: 'accept' }
    case 'ntp':
      return {}
    case 'sip':
      return { transport: 'udp' }
    case 'dhcp': {
      const params: Record<string, unknown> = { vendor_class: env('PROBEWARD_TEST_DHCP_VENDOR') }
      if (env('PROBEWARD_TEST_DHCP_INTERFACE'))
        params.interface = env('PROBEWARD_TEST_DHCP_INTERFACE')
      if (env('PROBEWARD_TEST_DHCP_SERVER'))
        params.expected_server = env('PROBEWARD_TEST_DHCP_SERVER')
      return params
    }
  }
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
  netsvc: {
    unavailable() {
      const missing = [
        'NETSVC_HOST',
        'NETSVC_PASSWORD',
        'LDAP_BASE',
        'LDAP_USER',
        'RADIUS_USER',
        'DHCP_VENDOR',
      ].filter((k) => !process.env[`PROBEWARD_TEST_${k}`])
      return missing.length
        ? `the protocol services lab is not configured (PROBEWARD_TEST_${missing.join(', _')} not set)`
        : null
    },
    group: 'Network services',
    intervalSecs: 5,
    timeoutSecs: 4,
    device: () => ({ name: 'Service host', address: netsvcHost() }),
    sensorParams: () => ({}),
    // The secret credential is what the LDAP sensor binds with: `bind name:password`.
    credential: () => ({
      kind: 'secret',
      value: `${process.env.PROBEWARD_TEST_LDAP_USER}:${process.env.PROBEWARD_TEST_NETSVC_PASSWORD}`,
    }),
    extraCredentials: () => [
      {
        setting: 'radius_credential',
        name: 'RADIUS test login',
        credential: {
          kind: 'radius',
          shared_secret: process.env.PROBEWARD_TEST_NETSVC_PASSWORD!,
          username: process.env.PROBEWARD_TEST_RADIUS_USER!,
          password: process.env.PROBEWARD_TEST_NETSVC_PASSWORD!,
        },
      },
    ],
    hide() {
      const host = netsvcHost()
      const octets = host.split('.')
      const net = octets.slice(0, 3).map(escape).join('\\.')
      const names = listVar('PROBEWARD_TEST_NETSVC_HIDE')
      const accounts = listVar('PROBEWARD_TEST_NETSVC_ACCOUNTS')
      const interfaceName = process.env.PROBEWARD_TEST_DHCP_INTERFACE
      const dns = (w: string) => `(?<![\\w-])${escape(w)}(?:\\.[a-z0-9-]+)*(?![\\w-])`
      const word = (w: string) => `(?<![\\w-])${escape(w)}(?![\\w-])`
      return [
        // The network interface's name carries the lab's name.
        ...(interfaceName ? [{ pattern: escape(interfaceName), replacement: 'eth0' }] : []),
        // The machine's own address becomes the documentation address, and every other address
        // of its network the same network under it.
        { pattern: `${escape(host)}(?!\\d)`, replacement: '192.0.2.10' },
        ...(octets.length === 4 ? [{ pattern: `${net}\\.(\\d+)`, replacement: '192.0.2.$1' }] : []),
        // Longest names first, so `lab.test` goes before `lab`.
        ...[...names]
          .sort((a, b) => b.length - a.length)
          .map((n) => ({ pattern: dns(n), replacement: 'example' })),
        ...accounts.map((a, i) => ({
          pattern: word(a),
          replacement: ['mailuser', 'svc-reader', 'user3'][i] ?? `user${i + 1}`,
        })),
      ]
    },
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
      {
        name: name === 'netsvc' ? 'Directory bind login' : 'Windows monitoring account',
        credential,
      },
      'credential',
    )
    // The credential of a lab machine goes where its sensors look: a Windows account under
    // the Windows setting, the directory bind login under the secret setting.
    settings[name === 'netsvc' ? 'secret_credential' : 'windows_credential'] = c.id
  }
  for (const extra of t.extraCredentials?.() ?? []) {
    const c = await post(
      '/api/v1/credentials',
      { name: extra.name, credential: extra.credential },
      'credential',
    )
    settings[extra.setting] = c.id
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
