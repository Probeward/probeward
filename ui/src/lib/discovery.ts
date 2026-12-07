/** Reading discovery results: what answered, what failed and why, and what applying would change. */
import type { DiscoveryProposal, DiscoveryResult } from '@/api/types'
import { nodeKey, type BuiltTree } from './treeModel'

export interface CheckLine {
  check: string
  ok: boolean
  detail: string
}

type Obj = Record<string, unknown>
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v)

const CHECK_LABEL: Record<string, string> = {
  icmp: 'Ping',
  ssh: 'SSH',
  'snmp:v2c': 'SNMP v1/v2c',
  'snmp:v3': 'SNMP v3',
  proxmox: 'Proxmox VE',
  vmware: 'VMware vSphere',
  docker: 'Docker',
  kubernetes: 'Kubernetes',
}

export function checkLabel(check: string): string {
  if (CHECK_LABEL[check]) return CHECK_LABEL[check]
  if (check.startsWith('tcp:')) return `TCP port ${check.slice(4)}`
  return check
}

/** The per-check outcomes the runtime recorded. Empty when the fingerprint has none. */
export function checksOf(fingerprint: unknown): CheckLine[] {
  if (!isObj(fingerprint) || !Array.isArray(fingerprint.checks)) return []
  return fingerprint.checks.filter(isObj).map((c) => ({
    check: String(c.check ?? '?'),
    ok: c.ok === true,
    detail: String(c.detail ?? ''),
  }))
}

/** One-line facts from the fingerprint: what the device says it is. */
export function identityOf(fingerprint: unknown): string[] {
  if (!isObj(fingerprint)) return []
  const out: string[] = []
  if (isObj(fingerprint.snmp)) {
    const s = fingerprint.snmp
    if (typeof s.sys_name === 'string' && s.sys_name) out.push(s.sys_name)
    if (typeof s.sys_descr === 'string' && s.sys_descr) out.push(s.sys_descr.slice(0, 120))
  }
  if (isObj(fingerprint.ssh) && typeof fingerprint.ssh.uname === 'string')
    out.push(fingerprint.ssh.uname)
  return out
}

/** Open TCP ports with a banner or not, for a short "what responded" line. */
export function openPorts(fingerprint: unknown): number[] {
  if (!isObj(fingerprint) || !Array.isArray(fingerprint.tcp)) return []
  return fingerprint.tcp
    .filter(isObj)
    .filter((t) => t.open === true)
    .map((t) => Number(t.port))
}

/**
 * "Reachability only": the address answered, but no richer protocol matched, so the only sensors
 * on offer say whether it is up. Judged from the proposal's protocol badge.
 */
export function reachabilityOnly(r: DiscoveryResult): boolean {
  return r.responded && r.proposal?.device.protocol === 'icmp'
}

export interface Preview {
  /** `new` when no device with this address exists yet. */
  state: 'new' | 'existing'
  deviceId: string | null
  deviceName: string | null
  /** Selected proposed sensors that the device does not have yet. */
  additions: DiscoveryProposal['sensors']
  /**
   * Proposed sensors that are listed but not selected by default (a stopped guest, a template) and
   * that the device lacks. Applying creates them only when you tick them.
   */
  optional: DiscoveryProposal['sensors']
  /** Proposed sensors the device already has (same kind and name); applying leaves them alone. */
  unchanged: DiscoveryProposal['sensors']
}

/**
 * What applying this result would do, judged against the current tree: rediscovery adds only
 * what is missing, keeps overrides and history, and creates no duplicates.
 */
export function previewFor(r: DiscoveryResult, tree: BuiltTree | null): Preview | null {
  const p = r.proposal
  if (!p) return null
  const sensors = p.sensors ?? []
  let device = null as null | {
    id: string
    name: string
    children: { name: string; data: unknown }[]
  }
  if (tree) {
    for (const n of tree.byKey.values()) {
      if (n.kind === 'device' && n.data.address === r.address) {
        device = {
          id: n.id,
          name: n.name,
          children: n.children.map((c) => ({ name: c.name, data: c.data })),
        }
        break
      }
    }
  }
  if (!device && r.device_id && tree) {
    const n = tree.byKey.get(nodeKey('device', r.device_id))
    if (n)
      device = {
        id: n.id,
        name: n.name,
        children: n.children.map((c) => ({ name: c.name, data: c.data })),
      }
  }
  const isSelected = (s: { selected?: boolean }) => s.selected !== false
  if (!device)
    return {
      state: 'new',
      deviceId: null,
      deviceName: null,
      additions: sensors.filter(isSelected),
      optional: sensors.filter((s) => !isSelected(s)),
      unchanged: [],
    }
  const have = (s: { kind: string; name: string }) =>
    device.children.some((c) => c.name === s.name && (c.data as { kind?: string }).kind === s.kind)
  return {
    state: 'existing',
    deviceId: device.id,
    deviceName: device.name,
    additions: sensors.filter((s) => !have(s) && isSelected(s)),
    optional: sensors.filter((s) => !have(s) && !isSelected(s)),
    unchanged: sensors.filter(have),
  }
}

type ProposedSensor = NonNullable<DiscoveryProposal['sensors']>[number]

/** A sensor applying an address can add, and whether it is ticked before anyone chooses. */
export interface Choosable {
  key: string
  name: string
  kind: string
  ticked: boolean
}

/** What can be ticked for an address: the selected additions first, ticked, then the optional. */
export function choosable(p: Preview | null): Choosable[] {
  if (!p) return []
  const row = (s: ProposedSensor, ticked: boolean): Choosable => ({
    key: s.discovery_key,
    name: s.name,
    kind: s.kind,
    ticked,
  })
  return [
    ...(p.additions ?? []).map((s) => row(s, true)),
    ...(p.optional ?? []).map((s) => row(s, false)),
  ]
}

/** The keys ticked before anyone chooses. */
export const defaultPicks = (p: Preview | null): Set<string> =>
  new Set(
    choosable(p)
      .filter((c) => c.ticked)
      .map((c) => c.key),
  )

/** At most this many Kubernetes namespaces can be named for one discovery. */
export const MAX_NAMESPACES = 32

const NAMESPACE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/

/**
 * The Kubernetes namespaces typed for a discovery, separated by commas, spaces or lines: `[]` for
 * none (every namespace but the system ones), or `'bad'` when one is not a namespace's name or
 * there are too many.
 */
export function namespaceList(text: string): string[] | 'bad' {
  const names = [
    ...new Set(
      text
        .split(/[\s,;]+/)
        .map((n) => n.trim())
        .filter(Boolean),
    ),
  ]
  if (names.length > MAX_NAMESPACES || !names.every((n) => NAMESPACE.test(n))) return 'bad'
  return names
}

export const JOB_ACTIVE = ['queued', 'running']
export const isActive = (status: string) => JOB_ACTIVE.includes(status)

const IPV4 = /^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)$/

/** What the wizard is filled in with when discovery is started from a device. */
export interface DiscoveryOrigin {
  address: string
  /** Empty for a device directly under the probe. */
  groupId: string
}

/**
 * Null when discovery cannot be run for the device: it scans IPv4 addresses only, runs from the
 * core and so for the local probe's devices only, and applying needs the right to configure both
 * the device and where new devices would go.
 */
export function discoveryOrigin(tree: BuiltTree | null, deviceId: string): DiscoveryOrigin | null {
  const device = tree?.byKey.get(nodeKey('device', deviceId))
  if (!tree || device?.kind !== 'device' || !IPV4.test(device.data.address)) return null
  const parent = device.parentKey ? tree.byKey.get(device.parentKey) : undefined
  if (!device.data.actions.includes('configure') || !parent?.data.actions.includes('configure'))
    return null
  for (let n = parent; n; n = n.parentKey ? tree.byKey.get(n.parentKey)! : undefined!) {
    if (n.kind === 'probe' && !n.data.is_local) return null
  }
  return { address: device.data.address, groupId: parent.kind === 'group' ? parent.id : '' }
}
