export const KIND_LABEL: Record<string, string> = {
  state_change: 'State change',
  suppression: 'Suppression',
  control_action: 'Control',
  delivery: 'Delivery',
  discovery: 'Discovery',
  simulation: 'Simulation',
  anomaly: 'Anomaly',
}

export const TIMELINE_KINDS = Object.keys(KIND_LABEL)

/**
 * Schedule and maintenance entries share the broad kinds above (so the kind filter keeps
 * working); `detail.type` names what actually happened.
 */
export const DETAIL_LABEL: Record<string, string> = {
  maintenance_started: 'Maintenance started',
  maintenance_ended: 'Maintenance ended',
  recovered_in_maintenance: 'Recovered in maintenance',
  probe_loss_held: 'Loss held (maintenance)',
  schedule_closed: 'Outside schedule',
  schedule_opened: 'Schedule opened',
  notification_held: 'Notification delayed',
  delayed_notification_sent: 'Notification released',
}

/** Which group of entries a label belongs to, for its icon. */
export type EntryGroup = 'maintenance' | 'schedule' | 'held' | 'released' | string

const DETAIL_GROUP: Record<string, EntryGroup> = {
  maintenance_started: 'maintenance',
  maintenance_ended: 'maintenance',
  recovered_in_maintenance: 'maintenance',
  probe_loss_held: 'maintenance',
  schedule_closed: 'schedule',
  schedule_opened: 'schedule',
  notification_held: 'held',
  delayed_notification_sent: 'released',
}

function detailType(detail: unknown): string | undefined {
  if (detail && typeof detail === 'object' && 'type' in detail) {
    const t = (detail as { type: unknown }).type
    return typeof t === 'string' ? t : undefined
  }
  return undefined
}

/** The label shown for one entry: its specific event when known, else its kind. */
export function entryLabel(e: { kind: string; detail?: unknown }): string {
  const t = detailType(e.detail)
  return (t && DETAIL_LABEL[t]) || KIND_LABEL[e.kind] || e.kind
}

/** The icon group of one entry: its specific event's group when known, else its kind. */
export function entryGroup(e: { kind: string; detail?: unknown }): EntryGroup {
  const t = detailType(e.detail)
  return (t && DETAIL_GROUP[t]) || e.kind
}

/** A time range preset for the timeline filter, as hours back from now. */
export const RANGES: { label: string; hours: number | null }[] = [
  { label: 'Last hour', hours: 1 },
  { label: 'Last 24 hours', hours: 24 },
  { label: 'Last 7 days', hours: 24 * 7 },
  { label: 'Last 30 days', hours: 24 * 30 },
  { label: 'All time', hours: null },
]
