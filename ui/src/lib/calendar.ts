/**
 * Presentation of schedules and maintenance windows. The server and engine decide when a
 * schedule is open or a window is in force; this file only describes them in words.
 */
import type {
  MaintenanceHandling,
  MaintenanceWindow,
  MonthDay,
  NodeKind,
  OutsideSchedule,
  ScheduleChoice,
  ScheduleSpec,
  Weekday,
  WeekOfMonth,
  WindowTiming,
} from '@/api/types'
import { formatDateTime, formatDuration } from './format'

export const WEEKDAYS: { value: Weekday; short: string; long: string }[] = [
  { value: 'mon', short: 'Mon', long: 'Monday' },
  { value: 'tue', short: 'Tue', long: 'Tuesday' },
  { value: 'wed', short: 'Wed', long: 'Wednesday' },
  { value: 'thu', short: 'Thu', long: 'Thursday' },
  { value: 'fri', short: 'Fri', long: 'Friday' },
  { value: 'sat', short: 'Sat', long: 'Saturday' },
  { value: 'sun', short: 'Sun', long: 'Sunday' },
]

const ORDER = new Map(WEEKDAYS.map((d, i) => [d.value, i]))

export const WEEKS: { value: WeekOfMonth; label: string }[] = [
  { value: 'first', label: 'first' },
  { value: 'second', label: 'second' },
  { value: 'third', label: 'third' },
  { value: 'fourth', label: 'fourth' },
  { value: 'last', label: 'last' },
]

/** `Mon-Fri`, `Mon, Wed, Fri`, `Every day`: runs of three or more consecutive days are joined. */
export function describeDays(days: Weekday[]): string {
  const idx = [...new Set(days)].map((d) => ORDER.get(d) ?? 0).sort((a, b) => a - b)
  if (idx.length === 7) return 'Every day'
  if (idx.length === 0) return 'No days'
  const parts: string[] = []
  let i = 0
  while (i < idx.length) {
    let j = i
    while (j + 1 < idx.length && idx[j + 1] === (idx[j] ?? 0) + 1) j++
    const a = WEEKDAYS[idx[i] ?? 0]?.short ?? ''
    const b = WEEKDAYS[idx[j] ?? 0]?.short ?? ''
    if (j - i >= 2) parts.push(`${a}-${b}`)
    else for (let k = i; k <= j; k++) parts.push(WEEKDAYS[idx[k] ?? 0]?.short ?? '')
    i = j + 1
  }
  return parts.join(', ')
}

/** `Mon-Fri 08:00-17:00; Sat 09:00-12:00 (Europe/Sarajevo)`. */
export function describeSpec(spec: ScheduleSpec): string {
  const ranges = spec.ranges
    .map((r) => {
      const overnight = r.end !== '24:00' && r.end <= r.start
      return `${describeDays(r.days)} ${r.start}-${r.end}${overnight ? ' (next day)' : ''}`
    })
    .join('; ')
  const n = spec.exceptions?.length ?? 0
  const ex = n ? `, closed on ${n} exception date${n === 1 ? '' : 's'}` : ''
  return `${ranges || 'Never open'} (${spec.time_zone})${ex}`
}

function describeMonthDay(d: MonthDay): string {
  if (d.type === 'day') return `day ${d.day}`
  const day = WEEKDAYS.find((w) => w.value === d.weekday)?.long ?? d.weekday
  return `the ${d.week} ${day}`
}

/** A window's timing in words. */
export function describeTiming(t: WindowTiming): string {
  switch (t.type) {
    case 'once':
      return `Once, ${formatDateTime(t.start)} to ${formatDateTime(t.end)}`
    case 'weekly':
      return `Weekly on ${describeDays(t.days)} at ${t.start} for ${formatDuration(
        t.duration_minutes * 60,
      )} (${t.time_zone})`
    case 'monthly':
      return `Monthly on ${describeMonthDay(t.day)} at ${t.start} for ${formatDuration(
        t.duration_minutes * 60,
      )} (${t.time_zone})`
  }
}

/** `Maintenance: Firmware upgrade until 02 Dec 2026, 10:00:00`. */
export function maintenanceText(m: Pick<MaintenanceHandling, 'name' | 'until'>): string {
  return `Maintenance: ${m.name} until ${formatDateTime(m.until)}`
}

export function outsideScheduleText(o: Pick<OutsideSchedule, 'name' | 'until'>): string {
  return o.until
    ? `Outside schedule ${o.name}, polling resumes ${formatDateTime(o.until)}`
    : `Outside schedule ${o.name}`
}

/** The own value of a node's monitoring schedule setting, as the editor's select value. */
export function choiceValue(c: ScheduleChoice | null | undefined): string {
  if (!c) return ''
  return c === 'always' ? 'always' : c.schedule
}

export function choiceFromValue(v: string): ScheduleChoice | null {
  if (!v) return null
  return v === 'always' ? 'always' : { schedule: v }
}

/**
 * Exception dates typed as text, one per line or separated by commas. Returns the sorted,
 * de-duplicated dates and the entries that are not real `YYYY-MM-DD` dates.
 */
export function parseDates(text: string): { dates: string[]; invalid: string[] } {
  const dates = new Set<string>()
  const invalid: string[] = []
  for (const raw of text.split(/[\s,;]+/)) {
    const s = raw.trim()
    if (!s) continue
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s)
    const d = m ? new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]))) : null
    if (d && m && d.getUTCMonth() === Number(m[2]) - 1 && d.getUTCDate() === Number(m[3])) {
      dates.add(s)
    } else {
      invalid.push(s)
    }
  }
  return { dates: [...dates].sort(), invalid }
}

/** `HH:MM` from 00:00 to 24:00. */
export function isLocalTime(s: string): boolean {
  const m = /^(\d{2}):(\d{2})$/.exec(s)
  if (!m) return false
  const h = Number(m[1])
  const min = Number(m[2])
  return min < 60 && (h < 24 || (h === 24 && min === 0))
}

/** The windows in force now, by `kind:id` of the node they are attached to. */
export function activeByNode(windows: MaintenanceWindow[]): Map<string, MaintenanceWindow> {
  const out = new Map<string, MaintenanceWindow>()
  for (const w of windows) {
    if (!w.active || !w.current) continue
    const key = `${w.node.type}:${w.node.id}`
    const prev = out.get(key)
    // Of overlapping windows the one that lasts longest, as the engine shows it.
    if (!prev || (prev.current && prev.current.end < w.current.end)) out.set(key, w)
  }
  return out
}

/** The default start of a new one-off window: the next whole quarter hour. */
export function nextQuarter(nowMs: number): Date {
  const q = 15 * 60 * 1000
  return new Date(Math.ceil((nowMs + 1) / q) * q)
}

/** A `Date` as the value of a `datetime-local` input, in the browser's zone. */
export function toLocalInput(d: Date): string {
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(
    d.getMinutes(),
  )}`
}

/** A `datetime-local` value (browser zone) as an RFC 3339 instant, or `null`. */
export function fromLocalInput(v: string): string | null {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(v)) return null
  const d = new Date(v)
  return Number.isNaN(d.getTime()) ? null : d.toISOString()
}

export const NODE_LABEL: Record<NodeKind, string> = {
  probe: 'probe',
  group: 'group',
  device: 'device',
  sensor: 'sensor',
}
