/**
 * Where a channel's name and unit come from. The server resolves each sensor's own channels
 * (parameters, template, what polls reported) and the list endpoint carries those a kind's
 * template does not describe; this module looks a channel up in them, then in the kind, and
 * shows the raw key with no unit only when neither knows it. Pure.
 */
import type { ChannelDetail, ChannelName, SensorChannelNames, SensorKindInfo } from '@/api/types'
import { formatValue } from './format'

type ValueLabel = ChannelName['value_map'][number]

/** What is shown for a channel: its name, its unit and the labels of its states. */
export interface ChannelMeta {
  name: string
  unit: string
  value_map: readonly ValueLabel[]
}

/** Looks a channel up by key; what each page builds from the data it holds. */
export type MetaOf = (key: string) => ChannelMeta

/** One sensor's channel names by key. */
export type ChannelNames = ReadonlyMap<string, ChannelName>

/** Every sensor's, by sensor id. */
export type ChannelNameIndex = ReadonlyMap<string, ChannelNames>

export function buildIndex(list: readonly SensorChannelNames[]): ChannelNameIndex {
  return new Map(list.map((s) => [s.sensor_id, new Map(s.channels.map((c) => [c.key, c]))]))
}

/** The name and unit to show for `key`. The sensor's own names win, then the kind's. */
export function channelMeta(
  key: string,
  names: ChannelNames | undefined,
  kind: SensorKindInfo | undefined,
): ChannelMeta {
  const own = names?.get(key)
  if (own) return { name: own.name, unit: own.unit, value_map: own.value_map }
  const templ = kind?.channels.find((c) => c.key === key)
  if (templ) return { name: templ.name, unit: templ.unit, value_map: templ.value_map }
  return { name: key, unit: '', value_map: [] }
}

/** The lookup for a page that holds the sensor's detail, whose channels are already resolved. */
export function metaOfDetail(channels: readonly ChannelDetail[] | undefined): MetaOf {
  const byKey = new Map((channels ?? []).map((c) => [c.key, c]))
  return (key) => {
    const c = byKey.get(key)
    return c
      ? { name: c.name, unit: c.unit, value_map: c.value_map }
      : { name: key, unit: '', value_map: [] }
  }
}

/** The label a channel gives a value, when the value is a whole number it has a label for. */
export function valueLabel(value: number | null | undefined, meta: ChannelMeta): string | null {
  if (value === null || value === undefined || !Number.isInteger(value)) return null
  return meta.value_map.find((l) => l.value === value)?.label ?? null
}

/** `Running` for a labelled state, otherwise the value with its unit. */
export function formatChannelValue(value: number | null | undefined, meta: ChannelMeta): string {
  return valueLabel(value, meta) ?? formatValue(value, meta.unit)
}

/**
 * True when a status carries a channel that neither the sensor's names nor its kind describe: a
 * push sender or script has started reporting something new, so the names are worth fetching
 * again.
 */
export function hasUndescribedKey(
  keys: readonly string[],
  names: ChannelNames | undefined,
  kind: SensorKindInfo | undefined,
): boolean {
  return keys.some((k) => !names?.has(k) && !kind?.channels.some((c) => c.key === k))
}
