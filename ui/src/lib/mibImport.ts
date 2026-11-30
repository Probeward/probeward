/**
 * The logic behind the MIB import dialog, apart from the screen: what the user chose becomes the
 * request the server drafts sensors from, lists are filtered and cut into pages, and the sizes and
 * units are written for a person. Everything the dialog shows from a MIB is untrusted text, so
 * nothing here builds markup.
 */
import type { MibCatalogue, MibColumn, MibScalar, MibSelection, MibTable } from '@/api/types'

/** The server takes 16 MiB of JSON; text that needs escaping grows, so the limit leaves room. */
export const MAX_MIB_BYTES = 12 * 1000 * 1000

/** How many items a long list shows before "Show more". */
export const PAGE_SIZE = 200

/** The most columns the server takes for one table selection. */
export const MAX_COLUMNS = 30

export function utf8Size(text: string): number {
  return new TextEncoder().encode(text).length
}

export function formatBytes(n: number): string {
  if (n < 1000) return `${n} B`
  if (n < 1_000_000) return `${(n / 1000).toFixed(n < 10_000 ? 1 : 0)} kB`
  return `${(n / 1_000_000).toFixed(1)} MB`
}

/** The message to show when the texts together are too large to send, or null when they fit. */
export function sizeProblem(sizes: readonly number[]): string | null {
  const total = sizes.reduce((a, b) => a + b, 0)
  if (total <= MAX_MIB_BYTES) return null
  return `The MIB files are ${formatBytes(total)} together. The limit is ${formatBytes(
    MAX_MIB_BYTES,
  )}: leave out the modules you do not need.`
}

/** "0.1 x raw, °C": how the raw value is scaled and what it is then counted in. */
export function formatUnit(unit: string | null | undefined, scale: number): string {
  const u = (unit ?? '').trim()
  const scaled = Number.isFinite(scale) && scale !== 1 && scale !== 0
  if (scaled && u) return `${scale} x raw, ${u}`
  if (scaled) return `${scale} x raw`
  return u
}

export function isCounter(cls: string): boolean {
  return cls === 'counter'
}

/** Every word of the query must appear in one of the fields, ignoring case. */
export function matchesQuery(query: string, ...fields: (string | null | undefined)[]): boolean {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean)
  if (words.length === 0) return true
  const hay = fields.join('\n').toLowerCase()
  return words.every((w) => hay.includes(w))
}

export function filterScalars(list: readonly MibScalar[], query: string): MibScalar[] {
  return list.filter((s) => matchesQuery(query, s.name, s.description, s.module))
}

/** A table matches when its own text or the name or description of any column does. */
export function filterTables(list: readonly MibTable[], query: string): MibTable[] {
  return list.filter((t) =>
    matchesQuery(
      query,
      t.name,
      t.description,
      t.module,
      ...t.columns.flatMap((c) => [c.name, c.description]),
    ),
  )
}

/** The first `shown` items, and how many more there are. */
export function page<T>(items: readonly T[], shown: number): { visible: T[]; hidden: number } {
  const n = Math.max(0, shown)
  return { visible: items.slice(0, n), hidden: Math.max(0, items.length - n) }
}

/** Objects of two modules can share a name, so the dialog keys them by both. */
export const objectKey = (module: string, name: string): string => `${module}::${name}`

export type RowMode = 'index' | 'name'

/** What the user entered for one table. */
export interface TableChoice {
  columns: string[]
  mode: RowMode
  index: string
  name: string
  nameColumn: string
}

export function emptyChoice(t: MibTable): TableChoice {
  return {
    columns: [],
    mode: 'index',
    index: '',
    name: '',
    nameColumn: t.name_column ?? textColumns(t)[0]?.name ?? '',
  }
}

const TEXTUAL = new Set(['text'])

/** The columns whose values can name a row. */
export function textColumns(t: MibTable): MibColumn[] {
  return t.columns.filter((c) => TEXTUAL.has(c.class))
}

/** What is missing before a table with columns can be requested, or null. */
export function choiceProblem(c: TableChoice): string | null {
  if (c.columns.length === 0) return null
  if (c.columns.length > MAX_COLUMNS) return `Choose at most ${MAX_COLUMNS} columns.`
  if (c.mode === 'index') {
    const v = c.index.trim()
    if (!v) return 'Give the row index, such as 1 or 1.4.'
    if (!/^\d+(\.\d+)*$/.test(v)) return 'The row index is numbers separated by dots.'
    return null
  }
  if (!c.name.trim()) return 'Give the name of the row.'
  return null
}

/** The request body's selections, in a stable order: scalars as listed, then tables as listed. */
export function buildSelections(
  catalogue: Pick<MibCatalogue, 'scalars' | 'tables'>,
  scalars: ReadonlySet<string>,
  tables: Readonly<Record<string, TableChoice | undefined>>,
): MibSelection[] {
  const out: MibSelection[] = []
  for (const s of catalogue.scalars) {
    if (scalars.has(objectKey(s.module, s.name)))
      out.push({ type: 'scalar', name: s.name, module: s.module })
  }
  for (const t of catalogue.tables) {
    const c = tables[objectKey(t.module, t.name)]
    if (!c || c.columns.length === 0) continue
    // Columns go in the table's own order, whatever order they were ticked in.
    const columns = t.columns.map((x) => x.name).filter((n) => c.columns.includes(n))
    out.push({
      type: 'table',
      table: t.name,
      module: t.module,
      columns,
      row:
        c.mode === 'index'
          ? { by: 'index', index: c.index.trim() }
          : {
              by: 'name',
              name: c.name.trim(),
              ...(c.nameColumn ? { name_column: c.nameColumn } : {}),
            },
    })
  }
  return out
}

/** A selection in words, for the errors the server gives by its position. */
export function describeSelection(s: MibSelection): string {
  if (s.type === 'scalar') return s.name
  const row = s.row.by === 'index' ? `row ${s.row.index}` : `row "${s.row.name}"`
  return `${s.table}, ${row}`
}
