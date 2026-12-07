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
 * The database servers are described the same way: `PROBEWARD_TEST_PGQ_*`, `_MYSQL_*` and
 * `_MSSQL_*` with `ADDR` (`host:port`), `USER` and `PASSWORD`, and `_HIDE` for names to mask.
 * A server on this machine (a container) is shown as it is; the SQL Server lab is masked.
 */
import { spawn, type ChildProcess } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import type { APIRequestContext } from '@playwright/test'
import { createHash, createHmac } from 'node:crypto'
import { request as httpsRequest } from 'node:https'
import { readState, UI_DIR } from './harness'
import type { TargetName } from './sensor-shots'
import { CSRF, treeOf } from './runtime'

export interface LocalTargets {
  httpPort: number
  tcpPort: number
  /** The runtime server's trap and syslog receivers (UDP, and TCP for syslog), on loopback. */
  trapPort: number
  syslogPort: number
  /** The runtime server's NetFlow/IPFIX and sFlow collectors (UDP), on loopback. */
  flowPort: number
  sflowPort: number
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
  /** More credentials, each set on the group under the setting that kind of sensor reads. */
  extraCredentials?(): { setting: string; name: string; credential: Record<string, unknown> }[]
  hide(): Hide[]
  /** Puts what the sensors will look at in place, before the first one is made. */
  prepare?(): Promise<void>
}

/** The namespace the CloudWatch pictures read; the target seeds it. */
export const AWS_NAMESPACE = 'Example/Web'

const sha256 = (data: string) => createHash('sha256').update(data).digest('hex')
const hmac = (key: string | Buffer, data: string) => createHmac('sha256', key).update(data).digest()

/**
 * Seeds the metrics of the CloudWatch picture with PutMetricData, signed here with Signature
 * Version 4 so that no AWS tool is needed. The service is a CloudWatch-compatible emulator with a
 * certificate nobody trusts, so the connection does not verify it.
 */
async function seedCloudwatch(): Promise<void> {
  const url = new URL(process.env.PROBEWARD_TEST_AWS_ENDPOINT!)
  const region = process.env.PROBEWARD_TEST_AWS_REGION!
  const now = Math.floor(Date.now() / 1000)
  const point = (name: string, i: number, value: number) => ({
    MetricName: name,
    Dimensions: [{ Name: 'Service', Value: 'web' }],
    Timestamp: now - i * 60,
    Value: value,
  })
  const data = []
  for (let i = 0; i < 55; i++) {
    data.push(point('Requests', i, 40 + Math.round(25 * Math.sin(i / 6)) + (i % 5)))
    data.push(point('Latency', i, 120 + Math.round(30 * Math.cos(i / 8)) + (i % 7)))
  }
  // A metric that exists but was last reported long before the look-back window.
  data.push(point('Idle', 120, 1))
  const body = JSON.stringify({ Namespace: AWS_NAMESPACE, MetricData: data })
  const target = 'GraniteServiceVersion20100801.PutMetricData'
  const stamp = new Date(now * 1000).toISOString().replace(/[-:]|\.\d{3}/g, '')
  const day = stamp.slice(0, 8)
  const headers: Record<string, string> = {
    'content-type': 'application/x-amz-json-1.0',
    host: url.host,
    'x-amz-date': stamp,
    'x-amz-target': target,
    'x-amzn-query-mode': 'true',
  }
  const names = Object.keys(headers).sort()
  const canonical =
    `POST\n/\n\n${names.map((n) => `${n}:${headers[n]}\n`).join('')}\n` +
    `${names.join(';')}\n${sha256(body)}`
  const scope = `${day}/${region}/monitoring/aws4_request`
  const toSign = ['AWS4-HMAC-SHA256', stamp, scope, sha256(canonical)].join('\n')
  let key = hmac(`AWS4${process.env.PROBEWARD_TEST_AWS_SECRET!}`, day)
  for (const part of [region, 'monitoring', 'aws4_request']) key = hmac(key, part)
  const signature = createHmac('sha256', key).update(toSign).digest('hex')
  const authorization =
    `AWS4-HMAC-SHA256 Credential=${process.env.PROBEWARD_TEST_AWS_KEY_ID!}/${scope}, ` +
    `SignedHeaders=${names.join(';')}, Signature=${signature}`
  await new Promise<void>((resolve, reject) => {
    const req = httpsRequest(
      url,
      {
        method: 'POST',
        path: '/',
        rejectUnauthorized: false,
        headers: { ...headers, authorization },
      },
      (res) => {
        res.resume()
        res.on('end', () =>
          res.statusCode === 200
            ? resolve()
            : reject(new Error(`PutMetricData: HTTP ${res.statusCode}`)),
        )
      },
    )
    req.on('error', reject)
    req.end(body)
  })
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

/** Accounts every Windows machine has; their names are not worth hiding on their own. */
const BUILT_IN_ACCOUNTS = new Set(['administrator', 'admin', 'guest'])

function winrmHost(prefix = 'WINRM'): { host: string; port: number | null } {
  const raw = process.env[`PROBEWARD_TEST_${prefix}_HOST`] ?? ''
  const m = /^(.*):(\d+)$/.exec(raw)
  return m ? { host: m[1]!, port: Number(m[2]) } : { host: raw, port: null }
}

/** `DOMAIN\user`, `user@realm` or `user`, split into the words to hide. */
function winrmAccount(prefix = 'WINRM'): { user: string; domain: string | null } {
  const raw = process.env[`PROBEWARD_TEST_${prefix}_USER`] ?? ''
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

/** `host:port` from a variable, with the port defaulting to the engine's own. */
function hostPort(raw: string, fallback: number): { host: string; port: number } {
  const m = /^(.*):(\d+)$/.exec(raw)
  return m ? { host: m[1]!, port: Number(m[2]) } : { host: raw, port: fallback }
}

/**
 * A database server, from `PROBEWARD_TEST_<prefix>_ADDR`, `_USER` and `_PASSWORD`. The sensor's
 * login is the `user:password` secret of the group. `maskLab` turns the address and the names in
 * `_HIDE` into neutral ones, for a server that is part of the lab and not a container here.
 */
function databaseTarget(
  prefix: string,
  label: string,
  fallbackPort: number,
  maskLab: boolean,
  extra: Record<string, unknown> = {},
): Target {
  const get = (k: string) => process.env[`PROBEWARD_TEST_${prefix}_${k}`] ?? ''
  return {
    unavailable() {
      const missing = ['ADDR', 'USER', 'PASSWORD'].filter((k) => !get(k))
      return missing.length
        ? `the ${label} server is not configured (PROBEWARD_TEST_${prefix}_${missing.join(', _')} not set)`
        : null
    },
    group: `${label} servers`,
    intervalSecs: 5,
    timeoutSecs: 4,
    device: () => ({ name: `${label} server`, address: hostPort(get('ADDR'), fallbackPort).host }),
    sensorParams: () => {
      const { port } = hostPort(get('ADDR'), fallbackPort)
      return { ...(port !== fallbackPort ? { port } : {}), ...extra }
    },
    credential: () => ({ kind: 'secret', value: `${get('USER')}:${get('PASSWORD')}` }),
    credentialSetting: { key: 'secret_credential', name: `${label} monitoring login` },
    hide() {
      if (!maskLab) return []
      const { host } = hostPort(get('ADDR'), fallbackPort)
      const word = (w: string) => `(?<![\\w-])${escape(w)}(?![\\w-])`
      const dns = (w: string) => `(?<![\\w-])${escape(w)}(?:\\.[a-z0-9-]+)*(?![\\w-])`
      const names = (process.env[`PROBEWARD_TEST_${prefix}_HIDE`] ?? '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
      return [
        ...names.map((n) => ({ pattern: dns(n), replacement: 'DBSERVER' })),
        { pattern: `${escape(host)}(?!\\d)`, replacement: '192.0.2.10' },
        { pattern: word(get('USER')), replacement: 'monitor' },
      ]
    },
  }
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

/**
 * The parameters of each kind on the industrial protocol target: an MQTT broker, a Modbus TCP
 * device and an OPC UA server, all on the machine `PROBEWARD_TEST_MQTT_HOST` names. The names
 * come from the variables the live Rust tests read: `PROBEWARD_TEST_MQTT_TOPIC`, `_ROUNDTRIP_TOPIC`,
 * `PROBEWARD_TEST_MODBUS_PORT`, `PROBEWARD_TEST_OPCUA_PORT` and `_NODE`.
 */
export function iotParams(
  kind: 'mqtt_broker' | 'mqtt_topic' | 'modbus' | 'opcua',
): Record<string, unknown> {
  const env = (n: string) => process.env[n] ?? ''
  // The lab's broker has a certificate from its own authority, which the probe host does not trust.
  const tls = { security: 'tls', authenticate: true, verify_tls: false }
  switch (kind) {
    case 'mqtt_broker':
      return {
        ...tls,
        round_trip: true,
        round_trip_topic: env('PROBEWARD_TEST_MQTT_ROUNDTRIP_TOPIC') || 'probeward/roundtrip',
      }
    case 'mqtt_topic':
      return {
        ...tls,
        topic: env('PROBEWARD_TEST_MQTT_TOPIC'),
        value_name: 'Setpoint',
        value_unit: 'degC',
      }
    case 'modbus':
      return {
        port: Number(env('PROBEWARD_TEST_MODBUS_PORT') || 502),
        unit_id: 1,
        reads: [
          { key: 'holding_0', name: 'Holding register 0', address: 0 },
          { key: 'input_0', name: 'Input register 0', table: 'input', address: 0 },
          {
            key: 'temperature',
            name: 'Temperature',
            table: 'input',
            address: 5,
            data_type: 'f32',
            unit: 'degC',
          },
        ],
      }
    case 'opcua':
      return {
        port: Number(env('PROBEWARD_TEST_OPCUA_PORT') || 4840),
        nodes: [
          {
            key: 'counter',
            name: 'Counter',
            node_id: env('PROBEWARD_TEST_OPCUA_NODE') || 'i=2267',
          },
          { key: 'service_level', name: 'Service level', node_id: 'i=2267' },
        ],
      }
  }
}

/**
 * The parameters of each kind on the web target. The page load looks at the HTTPS site on the
 * machine without checking its certificate, which a lab authority issued. The transaction signs
 * in to an identity server (Keycloak) on `PROBEWARD_TEST_WEB_KEYCLOAK_PORT` (default 8080) through
 * the authorisation code flow and reads the user's own record with the token it gets back; the
 * realm and the client are named by `PROBEWARD_TEST_WEB_REALM` and `PROBEWARD_TEST_WEB_CLIENT`.
 */
export function webParams(kind: 'http_page_load' | 'http_transaction'): Record<string, unknown> {
  if (kind === 'http_page_load') return { scheme: 'https', path: '/', verify_tls: false }
  const realm = process.env.PROBEWARD_TEST_WEB_REALM ?? ''
  const client = process.env.PROBEWARD_TEST_WEB_CLIENT ?? ''
  const base = `/realms/${realm}/protocol/openid-connect`
  return {
    scheme: 'http',
    port: Number(process.env.PROBEWARD_TEST_WEB_KEYCLOAK_PORT ?? 8080),
    steps: [
      {
        name: 'Authorisation page',
        path: `${base}/auth?client_id=${client}&response_type=code&scope=openid&redirect_uri=http%3A%2F%2Flocalhost%2Fcb`,
        must_contain: 'kc-form-login',
      },
      {
        name: 'Sign in',
        submit_form: {
          fields: [
            { name: 'username', value: '{{username}}' },
            { name: 'password', value: '{{password}}' },
          ],
        },
        expected_status: ['302'],
        max_redirects: 0,
        must_not_contain: 'Invalid username or password',
        extract: [{ name: 'code', from: 'location_query', key: 'code' }],
      },
      {
        name: 'Exchange the code',
        method: 'POST',
        path: `${base}/token`,
        form: [
          { name: 'grant_type', value: 'authorization_code' },
          { name: 'client_id', value: client },
          { name: 'code', value: '{{code}}' },
          { name: 'redirect_uri', value: 'http://localhost/cb' },
        ],
        extract: [{ name: 'access_token', from: 'json', key: 'access_token' }],
      },
      {
        name: 'User info',
        path: `${base}/userinfo`,
        bearer: 'access_token',
        must_contain: 'preferred_username',
      },
    ],
  }
}

/**
 * The lab's impairment target, from the variables the live Rust tests use: one address per
 * impairment (`PROBEWARD_TEST_NETEM_CLEAN`, `_DELAY100J`, `_DELAY80J_LOSS2`), the open port of
 * the clean one (`_OPEN_PORT`) and the port of the reflector on all of them (`_REFLECTOR_PORT`).
 * Each kind of picture watches the address that shows it best.
 */
type NetemKind = 'ping' | 'traceroute' | 'tcp_port_range' | 'qos'

const NETEM_ADDRESS: Record<NetemKind, string> = {
  ping: 'PROBEWARD_TEST_NETEM_DELAY80J_LOSS2',
  traceroute: 'PROBEWARD_TEST_NETEM_CLEAN',
  tcp_port_range: 'PROBEWARD_TEST_NETEM_CLEAN',
  qos: 'PROBEWARD_TEST_NETEM_DELAY100J',
}

export function netemParams(kind: NetemKind): Record<string, unknown> {
  const env = (n: string) => process.env[n] ?? ''
  switch (kind) {
    case 'ping':
      // Enough requests for a jitter, spaced so the target's delays do not overlap.
      return { count: 10, spacing_ms: 100 }
    case 'traceroute':
      return { method: 'icmp', expected_hop: env(NETEM_ADDRESS.traceroute) }
    case 'tcp_port_range': {
      const open = Number(env('PROBEWARD_TEST_NETEM_OPEN_PORT'))
      return {
        ports: `${open - 2}-${open + 2}`,
        expected_open: String(open),
        others_closed: true,
        connect_timeout_ms: 500,
      }
    }
    case 'qos':
      return {
        port: Number(env('PROBEWARD_TEST_NETEM_REFLECTOR_PORT')),
        count: 50,
        interval_ms: 20,
        one_way: true,
      }
  }
}

function netemTarget(
  kind: NetemKind,
  group: string,
  device: string,
  extraNeeds: string[] = [],
): Target {
  const variable = NETEM_ADDRESS[kind]
  const address = () => process.env[variable] ?? ''
  return {
    unavailable() {
      const missing = [variable, ...extraNeeds].filter((k) => !process.env[k])
      return missing.length
        ? `the impairment target is not configured (${missing.join(', ')} not set)`
        : null
    },
    group,
    intervalSecs: 5,
    timeoutSecs: 4,
    device: () => ({ name: device, address: address() }),
    sensorParams: () => ({}),
    credential: () => null,
    hide() {
      // Every address of the target's network becomes the same network of the documentation range.
      const octets = address().split('.')
      if (octets.length !== 4) return []
      const net = octets.slice(0, 3).map(escape).join('\\.')
      return [{ pattern: `${net}\\.(\\d+)`, replacement: '192.0.2.$1' }]
    },
  }
}

/**
 * A recording replayed by the lab's SNMP simulator, which answers each recording under its own
 * SNMPv2c community. Described by the variables the live Rust tests read:
 * `PROBEWARD_TEST_SNMPSIM_HOST` and the optional `_PORT`. The recordings are somebody else's
 * and are not in this repository; the pictures show what a sensor makes of one.
 */
function snmpsimTarget(recording: string, group: string, deviceName: string): Target {
  const host = () => process.env.PROBEWARD_TEST_SNMPSIM_HOST ?? ''
  const port = () => Number(process.env.PROBEWARD_TEST_SNMPSIM_PORT || 161)
  return {
    unavailable: () =>
      host() ? null : 'the SNMP simulator is not configured (PROBEWARD_TEST_SNMPSIM_HOST not set)',
    group,
    intervalSecs: 5,
    timeoutSecs: 4,
    device: () => ({ name: deviceName, address: host() }),
    sensorParams: () => (port() !== 161 ? { port: port() } : {}),
    credential: () => ({ kind: 'snmp_v2c', community: recording }),
    credentialSetting: { key: 'snmp_credential', name: `SNMP community of ${deviceName}` },
    hide() {
      const octets = host().split('.')
      return [
        { pattern: `${escape(host())}(?!\\d)`, replacement: '192.0.2.10' },
        // The community is the recording's name.
        { pattern: `(?<![\\w-])${escape(recording)}(?![\\w-])`, replacement: 'public' },
        ...(octets.length === 4
          ? [
              {
                pattern: `${octets.slice(0, 3).map(escape).join('\\.')}\\.(\\d+)`,
                replacement: '192.0.2.$1',
              },
            ]
          : []),
      ]
    },
  }
}

/**
 * An agent started here: net-snmp's `snmpd` serving a hand-written recording of a router through
 * the `pass` extension (crates/probeward-sensors/fixtures/snmprec), for a sensor kind that no
 * recording of a real device exists for. It listens on the loopback address and is stopped when
 * the run ends. Needs `snmpd` and `python3` on the path.
 */
function snmpExampleTarget(): Target {
  const port = 16100 + (process.pid % 800)
  let child: ChildProcess | null = null
  const missing = () => ['snmpd', 'python3'].filter((bin) => !onPath(bin))
  const python = () => onPath('python3') ?? 'python3'
  const start = () => {
    if (child) return
    const dir = mkdtempSync(join(tmpdir(), 'probeward-snmp-'))
    const snmprec = join(UI_DIR, '..', 'crates', 'probeward-sensors', 'fixtures', 'snmprec')
    const agent = join(snmprec, 'pass-agent.py')
    const recording = join(snmprec, 'cisco-qos-example.snmprec')
    const pass = (root: string) => `pass ${root} ${python()} ${agent} ${recording} ${root}\n`
    const conf = join(dir, 'snmpd.conf')
    writeFileSync(
      conf,
      `rocommunity public default\nview all included .1\n${pass('.1.3.6.1.2.1.31.1.1.1.1')}${pass('.1.3.6.1.4.1.9.9.166')}`,
    )
    child = spawn('snmpd', ['-C', '-c', conf, '-f', '-Lo', `udp:127.0.0.1:${port}`], {
      env: { ...process.env, SNMP_PERSISTENT_DIR: dir },
      stdio: 'ignore',
    })
    process.on('exit', () => child?.kill())
  }
  return {
    unavailable: () => {
      const m = missing()
      return m.length ? `${m.join(' and ')} not found on the path` : null
    },
    group: 'Routers',
    intervalSecs: 5,
    timeoutSecs: 4,
    device() {
      start()
      return { name: 'Branch router', address: '127.0.0.1' }
    },
    sensorParams: () => ({ port }),
    credential: () => ({ kind: 'snmp_v2c', community: 'public' }),
    credentialSetting: { key: 'snmp_credential', name: 'SNMP community of the routers' },
    hide: () => [],
  }
}

/** The full path of a program, or null: snmpd runs a `pass` program without searching the path. */
function onPath(bin: string): string | null {
  const dirs = [...(process.env.PATH ?? '').split(delimiter), '/usr/sbin', '/sbin']
  const dir = dirs.find((d) => d && existsSync(join(d, bin)))
  return dir ? join(dir, bin) : null
}

/**
 * A Windows machine reached over WinRM, described by `PROBEWARD_TEST_<prefix>_HOST`, `_USER` and
 * `_PASSWORD` and by an optional `_HIDE` list. Each entry of the list is `name` or `name=shown
 * instead`; a bare name is shown as `shownAs`, and it also hides when DNS labels follow it.
 */
function windowsTarget(
  prefix: string,
  group: string,
  deviceName: string,
  shownAs = 'WINSERVER',
): Target {
  return {
    unavailable() {
      const missing = ['HOST', 'USER', 'PASSWORD'].filter(
        (k) => !process.env[`PROBEWARD_TEST_${prefix}_${k}`],
      )
      return missing.length
        ? `the ${prefix} lab is not configured (PROBEWARD_TEST_${prefix}_${missing.join(', _')} not set)`
        : null
    },
    group,
    // Long enough for a WinRM poll of the slower kinds, short enough to keep the run quick.
    intervalSecs: 10,
    timeoutSecs: 8,
    device: () => ({ name: deviceName, address: winrmHost(prefix).host }),
    sensorParams: () => {
      const { port } = winrmHost(prefix)
      return port && port !== 5985 ? { port } : {}
    },
    credential: () => ({
      kind: 'windows',
      username: process.env[`PROBEWARD_TEST_${prefix}_USER`]!,
      password: process.env[`PROBEWARD_TEST_${prefix}_PASSWORD`]!,
    }),
    credentialSetting: { key: 'windows_credential', name: 'Windows monitoring account' },
    hide() {
      const { host } = winrmHost(prefix)
      const { user, domain } = winrmAccount(prefix)
      const names = (process.env[`PROBEWARD_TEST_${prefix}_HIDE`] ?? '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .map((entry) => {
          const eq = entry.indexOf('=')
          return eq > 0
            ? { name: entry.slice(0, eq).trim(), shown: entry.slice(eq + 1).trim() }
            : { name: entry, shown: shownAs }
        })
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
        ...names.map((n) => ({ pattern: dns(n.name), replacement: n.shown })),
        ...(domain ? [{ pattern: dns(domain), replacement: 'EXAMPLE' }] : []),
        { pattern: `${escape(host)}(?!\\d)`, replacement: '192.0.2.10' },
        ...(builtIn ? [] : [{ pattern: word(user), replacement: 'monitor' }]),
      ]
    },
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
    credentialSetting: { key: 'secret_credential', name: 'Directory bind login' },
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
  iot: {
    unavailable() {
      const missing = ['HOST', 'USER', 'PASSWORD'].filter(
        (k) => !process.env[`PROBEWARD_TEST_MQTT_${k}`],
      )
      return missing.length
        ? `the industrial protocol lab is not configured (PROBEWARD_TEST_MQTT_${missing.join(', _')} not set)`
        : null
    },
    group: 'Industrial devices',
    intervalSecs: 5,
    timeoutSecs: 4,
    device: () => ({
      name: 'Plant controller',
      address: process.env.PROBEWARD_TEST_MQTT_HOST ?? '',
    }),
    sensorParams: () => ({}),
    // The broker login; the Modbus and OPC UA sensors need no credential.
    credential: () => ({
      kind: 'login',
      username: process.env.PROBEWARD_TEST_MQTT_USER!,
      password: process.env.PROBEWARD_TEST_MQTT_PASSWORD!,
    }),
    credentialSetting: { key: 'login_credential', name: 'Broker login' },
    hide() {
      const host = process.env.PROBEWARD_TEST_MQTT_HOST ?? ''
      const user = process.env.PROBEWARD_TEST_MQTT_USER ?? ''
      const word = (w: string) => `(?<![\\w-])${escape(w)}(?![\\w-])`
      const dns = (w: string) => `(?<![\\w-])${escape(w)}(?:\\.[a-z0-9-]+)*(?![\\w-])`
      // The broker's own name and the words of the lab that its topics and names carry.
      const names = [
        process.env.PROBEWARD_TEST_MQTT_NAME ?? '',
        ...listVar('PROBEWARD_TEST_IOT_HIDE'),
      ].filter(Boolean)
      const unique = [...new Set(names)].sort((a, b) => b.length - a.length)
      return [
        ...unique.map((n) => ({ pattern: dns(n), replacement: 'example' })),
        { pattern: `${escape(host)}(?!\\d)`, replacement: '192.0.2.40' },
        ...(user ? [{ pattern: word(user), replacement: 'monitor' }] : []),
      ]
    },
  },
  // A lab server with a test account that has a normal shell and a small program, for the SSH
  // script sensor: the variables of `ssh_script_live.rs`.
  sshscript: {
    unavailable() {
      const missing = ['HOST', 'USER', 'PASSWORD', 'COMMAND', 'HOST_KEY'].filter(
        (k) => !process.env[`PROBEWARD_TEST_SSH_SCRIPT_${k}`],
      )
      return missing.length
        ? `the SSH script lab server is not configured (PROBEWARD_TEST_SSH_SCRIPT_${missing.join(', _')} not set)`
        : null
    },
    group: 'Linux servers',
    intervalSecs: 5,
    timeoutSecs: 8,
    device: () => ({
      name: 'Linux server',
      address: process.env.PROBEWARD_TEST_SSH_SCRIPT_HOST ?? '',
    }),
    sensorParams: () => ({}),
    credential: () => ({
      kind: 'ssh_password',
      username: process.env.PROBEWARD_TEST_SSH_SCRIPT_USER!,
      password: process.env.PROBEWARD_TEST_SSH_SCRIPT_PASSWORD!,
    }),
    credentialSetting: { key: 'ssh_credential', name: 'Script account' },
    hide() {
      const word = (w: string) => `(?<![\\w-])${escape(w)}(?![\\w-])`
      const dns = (w: string) => `(?<![\\w-])${escape(w)}(?:\\.[a-z0-9-]+)*(?![\\w-])`
      const host = process.env.PROBEWARD_TEST_SSH_SCRIPT_HOST ?? ''
      const user = process.env.PROBEWARD_TEST_SSH_SCRIPT_USER ?? ''
      const key = process.env.PROBEWARD_TEST_SSH_SCRIPT_HOST_KEY ?? ''
      const names = listVar('PROBEWARD_TEST_SSH_SCRIPT_HIDE').sort((a, b) => b.length - a.length)
      return [
        // The host's key is its own; the picture shows a made-up one.
        { pattern: escape(key), replacement: 'SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s' },
        ...names.map((n) => ({ pattern: dns(n), replacement: 'example' })),
        { pattern: `${escape(host)}(?!\\d)`, replacement: '192.0.2.30' },
        { pattern: word(user), replacement: 'monitor' },
      ]
    },
  },
  // A lab Docker host with the API on its TLS port. `PROBEWARD_TEST_DOCKER_CERT_FILE`, `_KEY_FILE`
  // and `_CA_FILE` (PEM files) become the group's TLS client credential; `_SHOT` is the container
  // to photograph, shown as `orders-api`; `_HIDE` lists further names to hide.
  dockersvc: {
    unavailable() {
      const missing = ['HOST', 'CERT_FILE', 'KEY_FILE', 'CA_FILE'].filter(
        (k) => !process.env[`PROBEWARD_TEST_DOCKER_${k}`],
      )
      return missing.length
        ? `the Docker lab host is not configured (PROBEWARD_TEST_DOCKER_${missing.join(', _')} not set)`
        : null
    },
    group: 'Container hosts',
    intervalSecs: 10,
    timeoutSecs: 8,
    device: () => ({
      name: 'Container host',
      address: process.env.PROBEWARD_TEST_DOCKER_HOST ?? '',
    }),
    sensorParams: () => {
      const port = process.env.PROBEWARD_TEST_DOCKER_PORT
      return port ? { port: Number(port) } : {}
    },
    credential: () => ({
      kind: 'tls_client',
      certificate: readFileSync(process.env.PROBEWARD_TEST_DOCKER_CERT_FILE!, 'utf8'),
      private_key: readFileSync(process.env.PROBEWARD_TEST_DOCKER_KEY_FILE!, 'utf8'),
      ca_certificate: readFileSync(process.env.PROBEWARD_TEST_DOCKER_CA_FILE!, 'utf8'),
    }),
    credentialSetting: { key: 'tls_client_credential', name: 'Docker client certificate' },
    hide() {
      const word = (w: string) => `(?<![\\w-])${escape(w)}(?![\\w-])`
      const dns = (w: string) => `(?<![\\w-])${escape(w)}(?:\\.[a-z0-9-]+)*(?![\\w-])`
      const host = process.env.PROBEWARD_TEST_DOCKER_HOST ?? ''
      const shot = process.env.PROBEWARD_TEST_DOCKER_SHOT ?? ''
      const names = listVar('PROBEWARD_TEST_DOCKER_HIDE').sort((a, b) => b.length - a.length)
      return [
        ...(shot ? [{ pattern: word(shot), replacement: 'orders-api' }] : []),
        ...names.map((n) => ({ pattern: dns(n), replacement: 'example' })),
        { pattern: `${escape(host)}(?!\\d)`, replacement: '192.0.2.31' },
      ]
    },
  },
  // A Kubernetes cluster's API server: the variables the live Rust tests read. The address is shown
  // as a documentation address, and the nodes' common prefix (taken from `_NODE`, `lab-` in
  // `lab-w1`) as `k8s-`; `_HIDE` lists further names to hide.
  k8s: {
    unavailable() {
      const missing = ['URL', 'TOKEN', 'CA', 'NODE'].filter(
        (k) => !process.env[`PROBEWARD_TEST_K8S_${k}`],
      )
      return missing.length
        ? `the Kubernetes lab is not configured (PROBEWARD_TEST_K8S_${missing.join(', _')} not set)`
        : null
    },
    group: 'Kubernetes clusters',
    intervalSecs: 10,
    timeoutSecs: 8,
    device: () => ({
      name: 'Production cluster',
      address: new URL(process.env.PROBEWARD_TEST_K8S_URL!).hostname,
    }),
    sensorParams: () => {
      const port = new URL(process.env.PROBEWARD_TEST_K8S_URL!).port
      return port && port !== '6443' ? { port: Number(port) } : {}
    },
    credential: () => ({
      kind: 'kubernetes',
      token: process.env.PROBEWARD_TEST_K8S_TOKEN!,
      ca_certificate: process.env.PROBEWARD_TEST_K8S_CA!,
    }),
    credentialSetting: { key: 'kubernetes_credential', name: 'Kubernetes read-only account' },
    hide() {
      const url = new URL(process.env.PROBEWARD_TEST_K8S_URL!)
      const node = process.env.PROBEWARD_TEST_K8S_NODE ?? ''
      const prefix = node.includes('-') ? node.slice(0, node.lastIndexOf('-') + 1) : ''
      const dns = (w: string) => `(?<![\\w-])${escape(w)}(?:\\.[a-z0-9-]+)*(?![\\w-])`
      const names = listVar('PROBEWARD_TEST_K8S_HIDE').sort((a, b) => b.length - a.length)
      return [
        ...names.map((n) => ({ pattern: dns(n), replacement: 'example' })),
        ...(prefix && prefix !== 'k8s-'
          ? [{ pattern: `(?<![\\w-])${escape(prefix)}`, replacement: 'k8s-' }]
          : []),
        { pattern: `${escape(url.hostname)}(?!\\d)`, replacement: '192.0.2.50' },
      ]
    },
  },
  netem_ping: netemTarget('ping', 'Remote sites', 'Remote site gateway'),
  netem_trace: netemTarget('traceroute', 'Network paths', 'Branch office router'),
  netem_ports: netemTarget('tcp_port_range', 'Exposed services', 'Public server', [
    'PROBEWARD_TEST_NETEM_OPEN_PORT',
  ]),
  netem_qos: netemTarget('qos', 'Voice links', 'Voice gateway', [
    'PROBEWARD_TEST_NETEM_REFLECTOR_PORT',
  ]),
  winrm: windowsTarget('WINRM', 'Windows servers', 'Windows server'),
  hyperv: windowsTarget('HYPERV', 'Hyper-V hosts', 'Hyper-V host', 'hyperv-host'),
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
  // A CloudWatch-compatible endpoint, such as AWS Emulator in a container on this machine.
  // `PROBEWARD_TEST_AWS_ENDPOINT` (a URL with an IP address), `_REGION`, `_KEY_ID`, `_SECRET`
  // and `_PIN`, the same variables the live Rust tests read.
  aws: {
    unavailable() {
      const missing = ['ENDPOINT', 'REGION', 'KEY_ID', 'SECRET', 'PIN'].filter(
        (k) => !process.env[`PROBEWARD_TEST_AWS_${k}`],
      )
      return missing.length
        ? `the AWS endpoint is not configured (PROBEWARD_TEST_AWS_${missing.join(', _')} not set)`
        : null
    },
    group: 'AWS accounts',
    intervalSecs: 10,
    timeoutSecs: 8,
    device: () => ({
      name: 'AWS CloudWatch',
      address: new URL(process.env.PROBEWARD_TEST_AWS_ENDPOINT!).hostname,
    }),
    sensorParams: () => ({ tls_fingerprint: process.env.PROBEWARD_TEST_AWS_PIN }),
    credential: () => ({
      kind: 'aws',
      access_key_id: process.env.PROBEWARD_TEST_AWS_KEY_ID!,
      secret_access_key: process.env.PROBEWARD_TEST_AWS_SECRET!,
    }),
    credentialSetting: { key: 'aws_credential', name: 'AWS monitoring key' },
    prepare: seedCloudwatch,
    hide() {
      const url = new URL(process.env.PROBEWARD_TEST_AWS_ENDPOINT!)
      return [
        // The address and the port of the container are shown as a documentation address.
        { pattern: `${escape(url.hostname)}:${escape(url.port)}`, replacement: '192.0.2.10:9297' },
        { pattern: `${escape(url.hostname)}(?!\\d)`, replacement: '192.0.2.10' },
      ]
    },
  },
  // Containers on this machine: their certificates are self-signed, so the sensors look at them
  // encrypted without verifying, which is what the docs say to do until a certificate is installed.
  postgres: databaseTarget('PGQ', 'PostgreSQL', 5432, false, { verify_tls: false }),
  mysql: databaseTarget('MYSQL', 'MySQL', 3306, false, { verify_tls: false }),
  // The SQL Server lab: masked.
  mssql: databaseTarget('MSSQL', 'SQL Server', 1433, true, { verify_tls: false }),
  // The lab's web server: a site with a page and assets, an identity server and a test service.
  // `PROBEWARD_TEST_WEB_HOST` is its address, `_USER` and `_PASSWORD` an account of the identity
  // server (made the group's login credential), and `_HIDE` a comma-separated list of names to hide.
  websvc: {
    unavailable() {
      const missing = ['HOST', 'USER', 'PASSWORD', 'REALM', 'CLIENT'].filter(
        (k) => !process.env[`PROBEWARD_TEST_WEB_${k}`],
      )
      return missing.length
        ? `the web lab is not configured (PROBEWARD_TEST_WEB_${missing.join(', _')} not set)`
        : null
    },
    group: 'Web servers',
    intervalSecs: 10,
    timeoutSecs: 8,
    device: () => ({ name: 'Web server', address: process.env.PROBEWARD_TEST_WEB_HOST ?? '' }),
    sensorParams: () => ({}),
    credential: () => ({
      kind: 'login',
      username: process.env.PROBEWARD_TEST_WEB_USER!,
      password: process.env.PROBEWARD_TEST_WEB_PASSWORD!,
    }),
    credentialSetting: { key: 'login_credential', name: 'Web sign-in account' },
    hide() {
      const word = (w: string) => `(?<![\\w-])${escape(w)}(?![\\w-])`
      const dns = (w: string) => `(?<![\\w-])${escape(w)}(?:\\.[a-z0-9-]+)*(?![\\w-])`
      const host = process.env.PROBEWARD_TEST_WEB_HOST ?? ''
      const realm = process.env.PROBEWARD_TEST_WEB_REALM ?? ''
      const client = process.env.PROBEWARD_TEST_WEB_CLIENT ?? ''
      const user = process.env.PROBEWARD_TEST_WEB_USER ?? ''
      // Longest first, so the client `lab-web` goes before the realm `lab`.
      const names = [...new Set([...listVar('PROBEWARD_TEST_WEB_HIDE')])].sort(
        (a, b) => b.length - a.length,
      )
      return [
        ...names.map((n) => ({ pattern: dns(n), replacement: 'example' })),
        { pattern: word(client), replacement: 'web-app' },
        { pattern: word(realm), replacement: 'example' },
        { pattern: `${escape(host)}(?!\\d)`, replacement: '192.0.2.10' },
        { pattern: word(user), replacement: 'monitor' },
      ]
    },
  },
  // A Veeam Backup & Replication server, from the variables the live Rust tests read:
  // `PROBEWARD_TEST_VEEAM_HOST`, `_USER`, `_PASSWORD`, `_JOB`, optionally `_FINGERPRINT` (without
  // it the certificate is not checked) and `_HIDE`, a comma-separated list of names that would
  // give the lab away, such as the server's host name.
  veeam: {
    unavailable() {
      const missing = ['HOST', 'USER', 'PASSWORD', 'JOB'].filter(
        (k) => !process.env[`PROBEWARD_TEST_VEEAM_${k}`],
      )
      return missing.length
        ? `the Veeam server is not configured (PROBEWARD_TEST_VEEAM_${missing.join(', _')} not set)`
        : null
    },
    group: 'Backup servers',
    intervalSecs: 10,
    timeoutSecs: 12,
    device: () => ({ name: 'Backup server', address: process.env.PROBEWARD_TEST_VEEAM_HOST! }),
    sensorParams: () =>
      process.env.PROBEWARD_TEST_VEEAM_FINGERPRINT
        ? { tls_fingerprint: process.env.PROBEWARD_TEST_VEEAM_FINGERPRINT }
        : { verify_tls: false },
    credential: () => ({
      kind: 'login',
      username: process.env.PROBEWARD_TEST_VEEAM_USER!,
      password: process.env.PROBEWARD_TEST_VEEAM_PASSWORD!,
    }),
    credentialSetting: { key: 'login_credential', name: 'Veeam monitoring account' },
    hide() {
      const host = process.env.PROBEWARD_TEST_VEEAM_HOST ?? ''
      // `DOMAIN\user` is hidden as the bare account name.
      const user = (process.env.PROBEWARD_TEST_VEEAM_USER ?? '').replace(/^.*\\/, '')
      const word = (w: string) => `(?<![\\w-])${escape(w)}(?![\\w-])`
      const dns = (w: string) => `(?<![\\w-])${escape(w)}(?:\\.[a-z0-9-]+)*(?![\\w-])`
      const names = (process.env.PROBEWARD_TEST_VEEAM_HIDE ?? '')
        .split(',')
        .map((n) => n.trim())
        .filter(Boolean)
      return [
        ...names.map((n) => ({ pattern: dns(n), replacement: 'backup-server' })),
        { pattern: `${escape(host)}(?!\\d)`, replacement: '192.0.2.30' },
        { pattern: word(user), replacement: 'monitor' },
      ]
    },
  },
  // The lab's protocol server: mail, FTP and SFTP. Everything comes from the environment the Rust
  // live tests use (`PROBEWARD_TEST_MAIL_*`, `PROBEWARD_TEST_SFTP_*`).
  snmpsim_nas: snmpsimTarget('dsm_ds214se-dsm7', 'Network storage', 'NAS'),
  snmpsim_printer: snmpsimTarget('dell-laser_s5830dn', 'Printers', 'Office printer'),
  snmpsim_env: snmpsimTarget('apc_emu', 'Server rooms', 'Environment monitor'),
  snmp_example: snmpExampleTarget(),
  mailsvc: {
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
    credentialSetting: { key: 'login_credential', name: 'Login account' },
    extraCredentials: () => [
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
      // The host name, its domain and each distinctive label of it, so that none is left
      // wherever it is written; then the accounts.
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
  await t.prepare?.()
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
  return {
    httpPort: s.httpTargetPort,
    tcpPort: s.tcpTargetPort,
    trapPort: s.trapPort,
    syslogPort: s.syslogPort,
    flowPort: s.flowPort,
    sflowPort: s.sflowPort,
  }
}
