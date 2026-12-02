/** How a sensor's aspects are put into words for rows and pages. Pure. */
import type { SensorKindInfo, SensorStatus } from '@/api/types'
import { channelMeta, formatChannelValue, type ChannelNames } from './channelNames'
import { hasAnomaly, type Level } from './status'

/** The health aspect as a display level. `null` health (never read) is Unknown. */
export function healthLevel(status: SensorStatus | null | undefined): Level {
  switch (status?.health) {
    case 'up':
      return hasAnomaly(status) ? 'warning' : 'up'
    case 'warning':
      return 'warning'
    case 'down':
      return 'down'
    default:
      return 'unknown'
  }
}

export interface FreshnessView {
  level: Level
  label: string
  detail: string | null
}

/** The freshness aspect, or `null` when the value is fresh and needs no mention. */
export function freshnessView(status: SensorStatus | null | undefined): FreshnessView | null {
  if (!status) return { level: 'unknown', label: 'Never polled', detail: null }
  if (status.freshness === 'fresh') return null
  if (status.freshness === 'collection_failure') {
    return {
      level: 'failure',
      label: 'Collection failure',
      detail: status.freshness_reason ?? status.message ?? null,
    }
  }
  return { level: 'unknown', label: 'Unknown', detail: status.freshness_reason ?? null }
}

export interface ValuePart {
  key: string
  name: string
  text: string
}

/**
 * The last good channel values as `name value unit` parts. Names and units come from the sensor's
 * own channel names first, then the kind's template (see `channelMeta`).
 */
export function valueParts(
  status: SensorStatus | null | undefined,
  kind: SensorKindInfo | undefined,
  names?: ChannelNames,
): ValuePart[] {
  if (!status) return []
  return status.last_values.map((v) => {
    const meta = channelMeta(v.key, names, kind)
    return {
      key: v.key,
      name: meta.name,
      text: formatChannelValue(v.value, meta),
    }
  })
}

export function valueSummary(
  status: SensorStatus | null | undefined,
  kind: SensorKindInfo | undefined,
  max = 2,
  names?: ChannelNames,
): string {
  const parts = valueParts(status, kind, names)
  if (parts.length === 0) return ''
  const shown = parts.slice(0, max).map((p) => p.text)
  const more = parts.length - shown.length
  return more > 0 ? `${shown.join(' · ')} +${more}` : shown.join(' · ')
}
