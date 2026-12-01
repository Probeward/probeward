/** Formatting for durations, ages, values and units. Pure, so it is all unit-tested. */

/** `90` -> `1 m 30 s`; `3600` -> `1 h`; two units at most. */
export function formatDuration(totalSecs: number): string {
  const secs = Math.max(0, Math.round(totalSecs))
  if (secs < 60) return `${secs} s`
  const units: [string, number][] = [
    ['d', 86400],
    ['h', 3600],
    ['m', 60],
    ['s', 1],
  ]
  const parts: string[] = []
  let rest = secs
  for (const [label, size] of units) {
    const n = Math.floor(rest / size)
    if (n > 0) {
      parts.push(`${n} ${label}`)
      rest -= n * size
    }
    if (parts.length === 2) break
  }
  return parts.join(' ')
}

/** A short age: `12 s`, `5 m`, `3 h`, `2 d`. Rounds down; never negative. */
export function formatAge(fromMs: number, nowMs: number): string {
  const secs = Math.max(0, Math.floor((nowMs - fromMs) / 1000))
  if (secs < 60) return `${secs} s`
  if (secs < 3600) return `${Math.floor(secs / 60)} m`
  if (secs < 86400) return `${Math.floor(secs / 3600)} h`
  return `${Math.floor(secs / 86400)} d`
}

export function ageOf(iso: string | null | undefined, nowMs: number): string | null {
  if (!iso) return null
  const t = Date.parse(iso)
  if (Number.isNaN(t)) return null
  return formatAge(t, nowMs)
}

/** Time until a moment: `in 14 m`; `now` if it is already past. */
export function formatUntil(iso: string, nowMs: number): string {
  const t = Date.parse(iso)
  if (Number.isNaN(t) || t <= nowMs) return 'now'
  return `in ${formatAge(nowMs, t)}`
}

const dateTime = new Intl.DateTimeFormat('en-GB', {
  year: 'numeric',
  month: 'short',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
})

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return ''
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? '' : dateTime.format(d)
}

export function formatTime(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  return d.toLocaleTimeString('en-GB', { hour12: false })
}

const SI = ['', 'k', 'M', 'G', 'T']

/** Significant-digit number formatting that stays short: `12.3`, `1.2 k`, `0.004`. */
export function formatNumber(v: number): string {
  if (!Number.isFinite(v)) return String(v)
  const abs = Math.abs(v)
  if (abs === 0) return '0'
  if (abs >= 1000) {
    let i = 0
    let x = v
    while (Math.abs(x) >= 1000 && i < SI.length - 1) {
      x /= 1000
      i++
    }
    return `${trim(x, 1)}${SI[i]}`
  }
  if (abs >= 100) return trim(v, 0)
  if (abs >= 10) return trim(v, 1)
  if (abs >= 1) return trim(v, 2)
  return trim(v, 3)
}

/**
 * An axis label with as many decimals as the tick step needs, so ticks 0.1 apart on a signal near
 * 150 read `150.1`, `150.2` rather than `150` each time. Large values keep the SI suffix.
 */
export function formatAxisNumber(v: number, step: number): string {
  if (!Number.isFinite(v)) return String(v)
  if (v === 0) return '0'
  let i = 0
  while (Math.abs(v) / 1000 ** i >= 1000 && i < SI.length - 1) i++
  const scaled = step / 1000 ** i
  const decimals =
    Number.isFinite(scaled) && scaled > 0
      ? Math.min(9, Math.max(0, Math.ceil(-Math.log10(scaled) - 1e-9)))
      : 2
  return `${trim(v / 1000 ** i, decimals)}${SI[i]}`
}

function trim(v: number, digits: number): string {
  return Number(v.toFixed(digits)).toString()
}

const BYTE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']

export function formatBytes(bytes: number): string {
  let v = Math.max(0, bytes)
  let i = 0
  while (v >= 1024 && i < BYTE_UNITS.length - 1) {
    v /= 1024
    i++
  }
  return `${i === 0 ? Math.round(v) : trim(v, v >= 100 ? 0 : 1)} ${BYTE_UNITS[i]}`
}

/**
 * A value with its unit: `12.3 ms`, `97 %`. Units that have a natural larger form are converted:
 * bytes to KiB and up, seconds to days and hours, milliseconds from a second up.
 */
export function formatValue(value: number | null | undefined, unit: string | undefined): string {
  if (value === null || value === undefined) return 'no value'
  if (unit === 'B') return formatBytes(value)
  if (unit === 's' && Math.abs(value) >= 60) return formatDuration(value)
  if (unit === 'ms' && Math.abs(value) >= 1000) return `${formatNumber(value / 1000)} s`
  const n = formatNumber(value)
  if (!unit) return n
  return `${n} ${unit}`
}

/** `1 h` style label for a configured number of seconds. */
export function formatSeconds(secs: number): string {
  if (secs === 0) return 'off'
  return formatDuration(secs)
}
