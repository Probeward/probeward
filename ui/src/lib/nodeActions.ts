/**
 * Which actions a node offers, as plain data. The tree's row menu, its context menu and the
 * node pages all render this one list, so they cannot drift apart.
 */
import type { Action } from '@/api/types'
import type { NodeType } from './treeModel'

export type ActionId =
  | 'open'
  | 'scan_now'
  | 'acknowledge'
  | 'simulate'
  | 'clear_simulation'
  | 'pause'
  | 'resume'
  | 'add_group'
  | 'add_device'
  | 'add_sensor'
  | 'import_mib'
  | 'discover'
  | 'move'
  | 'export'
  | 'import'
  | 'delete'

export interface ActionItem {
  id: ActionId
  label: string
  /** A lucide icon name resolved by the menu component. */
  icon: string
  destructive?: boolean
  /** A separator is drawn before this item. */
  separated?: boolean
}

export interface ActionSubject {
  kind: NodeType
  paused: boolean
  /** What the caller may do on this node, from the API. */
  actions: readonly Action[]
  /** Sensors only: the kind, for what a kind does not offer. */
  sensorKind?: string
  /** Sensors only. */
  simulated?: boolean
  hasOpenIncident?: boolean
  isLocalProbe?: boolean
  /** Devices only: discovery can be run for its address. */
  discoverable?: boolean
}

/**
 * The menu for a node, from what the caller may do there (`here`, the node's actions) and on the
 * root (`global`, for export and import).
 */
export function actionsFor(
  subject: ActionSubject,
  here: readonly Action[],
  global: readonly Action[] = [],
): ActionItem[] {
  // One way to the node's page, where it is also edited: no second entry for editing.
  const out: ActionItem[] = [{ id: 'open', label: `Open ${subject.kind} page`, icon: 'ArrowRight' }]
  const control = here.includes('control')
  const configure = here.includes('configure')
  const { kind } = subject

  if (kind === 'sensor' && control) {
    // A push sensor is never polled: its sender reports to its push URL.
    if (subject.sensorKind !== 'http_push')
      out.push({ id: 'scan_now', label: 'Scan now', icon: 'RefreshCw', separated: true })
    if (subject.hasOpenIncident)
      out.push({ id: 'acknowledge', label: 'Acknowledge', icon: 'UserCheck' })
    out.push(
      subject.simulated
        ? { id: 'clear_simulation', label: 'Clear simulated error', icon: 'FlaskConical' }
        : { id: 'simulate', label: 'Simulate error', icon: 'FlaskConical' },
    )
  }
  if (configure && (kind === 'probe' || kind === 'group')) {
    out.push({ id: 'add_group', label: 'Add group', icon: 'FolderPlus', separated: true })
    out.push({ id: 'add_device', label: 'Add device', icon: 'Server' })
  }
  if (configure && kind === 'device') {
    out.push({ id: 'add_sensor', label: 'Add sensor', icon: 'Plus', separated: true })
    out.push({ id: 'import_mib', label: 'Import from MIB', icon: 'FileUp' })
    if (subject.discoverable) out.push({ id: 'discover', label: 'Discover sensors', icon: 'Radar' })
  }
  if (control)
    out.push(
      subject.paused
        ? { id: 'resume', label: 'Resume', icon: 'Play', separated: kind === 'sensor' }
        : { id: 'pause', label: 'Pause', icon: 'Pause', separated: kind === 'sensor' },
    )
  if (configure && (kind === 'group' || kind === 'device'))
    out.push({ id: 'move', label: 'Move', icon: 'Move' })
  // Files are configuration of the whole tree, which only administrators read and change.
  if (global.includes('administer')) {
    out.push({ id: 'export', label: 'Export as files', icon: 'Download', separated: true })
    if (kind === 'probe' || kind === 'group')
      out.push({ id: 'import', label: 'Import files here', icon: 'Upload' })
  }
  if (configure && kind !== 'probe') {
    out.push({ id: 'delete', label: 'Delete', icon: 'Trash2', destructive: true, separated: true })
  }
  return out
}

export interface PausePreset {
  label: string
  minutes: number | null
}

export const PAUSE_PRESETS: PausePreset[] = [
  { label: '15 minutes', minutes: 15 },
  { label: '1 hour', minutes: 60 },
  { label: '4 hours', minutes: 240 },
  { label: 'Until resumed', minutes: null },
]

/** The server's delete preview as sentences, skipping zeros. */
export function describeDeletePreview(p: {
  groups: number
  devices: number
  sensors: number
  incidents: number
  scans: number
  dependencies: number
}): string[] {
  const line = (n: number, one: string, many = `${one}s`) =>
    n > 0 ? `${n.toLocaleString('en-GB')} ${n === 1 ? one : many}` : null
  return [
    line(p.groups, 'group'),
    line(p.devices, 'device'),
    line(p.sensors, 'sensor'),
    line(p.dependencies, 'dependency', 'dependencies'),
    line(p.incidents, 'incident'),
    line(p.scans, 'stored scan result'),
  ].filter((l): l is string => l !== null)
}

/**
 * The newest version of a node this tab has written. A page's copy of the node reloads a moment
 * after a pause, so a quick Resume would otherwise send the old version and be refused as if
 * someone else had changed it.
 */
const written = new Map<string, number>()

export function rememberVersion(kind: NodeType, id: string, version: number): void {
  const key = `${kind}:${id}`
  written.set(key, Math.max(version, written.get(key) ?? 0))
}

export function versionFor(t: { kind: NodeType; id: string; version: number }): number {
  return Math.max(t.version, written.get(`${t.kind}:${t.id}`) ?? 0)
}
