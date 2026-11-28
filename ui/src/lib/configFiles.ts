/**
 * Export and import of the tree as files: the shapes the API returns for a plan, a way to read
 * the files a person chose in the browser, and short texts for showing a plan.
 */
import type { NodeType } from './treeModel'

export type PlanAction = 'created' | 'changed' | 'moved' | 'renamed' | 'removed'

export interface FieldChange {
  field: string
  old?: unknown
  new?: unknown
}

export interface PlanItem {
  action: PlanAction
  kind: string
  id?: string
  name: string
  path: string[]
  moved_from?: string[]
  renamed_from?: string
  changes: FieldChange[]
  note?: string
}

export interface Counts {
  created: number
  changed: number
  moved: number
  renamed: number
  removed: number
  unchanged: number
}

export interface CredentialNeed {
  name: string
  kind?: string
  status: string
  details?: Record<string, unknown>
  used_by: string[]
  used_by_total: number
}

export interface Plan {
  plan_id: string
  revision: number
  applicable: boolean
  options: { prune: boolean; clone: boolean }
  summary: Record<string, Counts>
  items: PlanItem[]
  requirements: CredentialNeed[]
  blocked: { code: string; message: string }[]
  left_alone: Record<string, number>
  history_loss: { sensors: number; scans: number; incidents: number }
  notes: string[]
}

export interface Problem {
  file: string
  line?: number
  column?: number
  path: string
  message: string
}

export interface ImportOptions {
  prune: boolean
  clone: boolean
  /** The id of the site or group the files go under. */
  under?: string
}

/** The files of an import: relative path to text. */
export type FileSet = Record<string, string>

const MAX_FILE_BYTES = 32 * 1024 * 1024

export interface ReadResult {
  files: FileSet
  /** Names of files that were left out, with the reason. */
  skipped: string[]
}

/**
 * Read what the user chose. A folder choice carries relative paths in `webkitRelativePath`
 * (starting with the folder's own name, which is dropped); single files are placed at the top.
 * Only `.yaml` and `.yml` files are read. Hidden files and folders are skipped.
 */
export async function readChosen(list: FileList | File[]): Promise<ReadResult> {
  const files: FileSet = {}
  const skipped: string[] = []
  for (const f of Array.from(list)) {
    const rel = (f as File & { webkitRelativePath?: string }).webkitRelativePath
    const path = rel ? rel.split('/').slice(1).join('/') : f.name
    if (path.split('/').some((s) => s.startsWith('.'))) continue
    if (!/\.ya?ml$/i.test(path)) {
      skipped.push(`${path}: not a YAML file`)
      continue
    }
    if (f.size > MAX_FILE_BYTES) {
      skipped.push(`${path}: larger than 32 MiB`)
      continue
    }
    files[path] = await f.text()
  }
  return { files, skipped }
}

export function exportQuery(
  kind: NodeType | 'tree',
  id: string | null,
  layout: 'directory' | 'single',
): string {
  const scope = kind === 'tree' ? 'tree' : kind
  const q = new URLSearchParams({
    scope,
    layout,
    format: layout === 'single' ? 'yaml' : 'tar',
  })
  if (id) q.set('id', id)
  return `/api/v1/config/export?${q.toString()}`
}

/** A value from a plan as it reads best in one line. */
export function showValue(v: unknown): string {
  if (v === undefined || v === null) return 'not set'
  if (typeof v === 'string') return v === '' ? '(empty)' : `"${v}"`
  return JSON.stringify(v)
}

export const ACTION_LABEL: Record<PlanAction, string> = {
  created: 'Create',
  changed: 'Change',
  moved: 'Move',
  renamed: 'Rename',
  removed: 'Remove',
}

const KIND_LABEL: Record<string, string> = {
  site: 'site',
  group: 'group',
  device: 'device',
  sensor: 'sensor',
  maintenance_window: 'maintenance window',
  schedule: 'schedule',
  destination: 'destination',
}

export function kindLabel(kind: string): string {
  return KIND_LABEL[kind] ?? kind
}

/** "3 created, 1 changed" over every kind, skipping zeros. */
export function summaryLine(plan: Plan): string {
  const total: Counts = { created: 0, changed: 0, moved: 0, renamed: 0, removed: 0, unchanged: 0 }
  for (const c of Object.values(plan.summary)) {
    for (const k of Object.keys(total) as (keyof Counts)[]) total[k] += c[k]
  }
  const parts = (['created', 'changed', 'moved', 'renamed', 'removed'] as const)
    .filter((k) => total[k] > 0)
    .map((k) => `${total[k].toLocaleString('en-GB')} ${k}`)
  if (parts.length === 0) return 'Nothing to change'
  return parts.join(', ')
}

/** The sentence that says what is lost when sensors are removed. */
export function historyLossLine(plan: Plan): string | null {
  const h = plan.history_loss
  if (h.sensors === 0) return null
  const n = (x: number, one: string, many = `${one}s`) =>
    `${x.toLocaleString('en-GB')} ${x === 1 ? one : many}`
  return `The history of ${n(h.sensors, 'sensor')} is deleted with them: ${n(h.scans, 'stored scan result')} and ${n(h.incidents, 'incident')}.`
}
