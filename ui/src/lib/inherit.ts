/**
 * Presentation of inherited settings: every field shows its effective value and where
 * the value comes from, and a field can be overridden or cleared back to the inherited value.
 */
import type { EffectiveSettings, NodeRef, NodeSettings, Source } from '@/api/types'
import { formatSeconds } from './format'

export type SettingKey =
  | 'interval_secs'
  | 'timeout_secs'
  | 'failure_count'
  | 'repeat_interval_secs'
  | 'max_concurrent_polls'
  | 'settle_secs'
  | 'snmp_credential'
  | 'ssh_credential'
  | 'windows_credential'
  | 'radius_credential'
  | 'vsphere_credential'
  | 'tls_client_credential'
  | 'aws_credential'
  | 'kubernetes_credential'
  | 'notify'
  | 'secret_credential'
  | 'login_credential'
  | 'monitoring_schedule'

export type SettingType = 'seconds' | 'count' | 'credential' | 'notify' | 'schedule'

export interface SettingDef {
  key: SettingKey
  label: string
  type: SettingType
  hint: string
  min?: number
  max?: number
  /** For credential fields: which credential kinds fit. */
  credentialKinds?: string[]
}

export const SETTING_DEFS: SettingDef[] = [
  {
    key: 'interval_secs',
    label: 'Scan interval',
    type: 'seconds',
    hint: 'How often each sensor is polled.',
    min: 5,
    max: 86400,
  },
  {
    key: 'timeout_secs',
    label: 'Timeout',
    type: 'seconds',
    hint: 'How long a poll may take before it counts as failed. Kept below the interval.',
    min: 1,
    max: 3600,
  },
  {
    key: 'failure_count',
    label: 'Failure count',
    type: 'count',
    hint: 'Consecutive failed polls before an incident opens.',
    min: 1,
    max: 100,
  },
  {
    key: 'repeat_interval_secs',
    label: 'Repeat interval',
    type: 'seconds',
    hint: 'Seconds between repeat notifications while unacknowledged. 0 turns repeats off.',
    min: 0,
    max: 604800,
  },
  {
    key: 'max_concurrent_polls',
    label: 'Concurrent polls per device',
    type: 'count',
    hint: 'How many polls may run against one device at the same time.',
    min: 1,
    max: 64,
  },
  {
    key: 'settle_secs',
    label: 'Settling time',
    type: 'seconds',
    hint: 'After something this device depends on recovers, or one of its sensors reports a restart, its sensors other than the master check wait this long before opening a new incident. 0 turns it off.',
    min: 0,
    max: 3600,
  },
  {
    key: 'snmp_credential',
    label: 'SNMP credential',
    type: 'credential',
    hint: 'Used by SNMP sensors below this node.',
    credentialKinds: ['snmp_v2c', 'snmp_v3'],
  },
  {
    key: 'ssh_credential',
    label: 'SSH credential',
    type: 'credential',
    hint: 'Used by SSH sensors below this node.',
    credentialKinds: ['ssh_password', 'ssh_key'],
  },
  {
    key: 'windows_credential',
    label: 'Windows credential',
    type: 'credential',
    hint: 'Used by Windows (WinRM) sensors below this node.',
    credentialKinds: ['windows'],
  },
  {
    key: 'radius_credential',
    label: 'RADIUS credential',
    type: 'credential',
    hint: 'The shared secret and the login used by RADIUS sensors below this node.',
    credentialKinds: ['radius'],
  },
  {
    key: 'vsphere_credential',
    label: 'vSphere credential',
    type: 'credential',
    hint: 'Used by VMware sensors below this node: an ESXi host or vCenter.',
    credentialKinds: ['vsphere'],
  },
  {
    key: 'tls_client_credential',
    label: 'TLS client credential',
    type: 'credential',
    hint: 'A client certificate and key used by the Docker sensors below this node.',
    credentialKinds: ['tls_client'],
  },
  {
    key: 'aws_credential',
    label: 'AWS credential',
    type: 'credential',
    hint: 'The access key used by AWS CloudWatch sensors below this node. It needs only cloudwatch:GetMetricData and cloudwatch:ListMetrics.',
    credentialKinds: ['aws'],
  },
  {
    key: 'kubernetes_credential',
    label: 'Kubernetes credential',
    type: 'credential',
    hint: 'The service account token used by Kubernetes sensors below this node. Give the account only the read-only role the documentation shows.',
    credentialKinds: ['kubernetes'],
  },
  {
    key: 'notify',
    label: 'Notification rules',
    type: 'notify',
    hint: 'Who is told when an incident opens. A list here replaces the inherited one as a whole.',
  },
  {
    key: 'secret_credential',
    label: 'Secret credential',
    type: 'credential',
    hint: 'A token or login used by sensors that call a web API or bind to a directory: Proxmox, Redfish, REST, Prometheus, HTTP content, LDAP and scripts.',
    credentialKinds: ['secret'],
  },
  {
    key: 'login_credential',
    label: 'Login credential',
    type: 'credential',
    hint: 'A user name and password used by the mail, FTP and MQTT sensors below this node: SMTP, IMAP, POP3, mail round trip, FTP, MQTT broker and MQTT topic.',
    credentialKinds: ['login'],
  },
  {
    key: 'monitoring_schedule',
    label: 'Monitoring schedule',
    type: 'schedule',
    hint: 'Outside the schedule sensors are not polled and no incident opens. "Always" here overrides a schedule set higher up.',
  },
]

/**
 * The note an "Add sensor" form shows when the kind needs a credential taken from an inherited
 * setting, named after that setting, or null when the source is not one of them.
 */
export function credentialNote(source: string): string | null {
  const def = SETTING_DEFS.find((d) => d.key === source && d.type === 'credential')
  if (!def) return null
  const article = /^[aeiou]|^S[NS]/i.test(def.label) ? 'an' : 'a'
  const name = def.label
    .replace(/ credential$/, '')
    .replace(/^(Secret|Login)$/, (w) => w.toLowerCase())
  return `This sensor needs ${article} ${name} credential. Set one on the device, or on a group or probe above it.`
}

export type SourceTone = 'own' | 'inherited' | 'default'

export interface SourceLabel {
  tone: SourceTone
  /** `set here`, `inherited from group Servers`, `default`. */
  text: string
  /** The node to link to when inherited. */
  link: NodeRef | null
}

export function describeSource(source: Source, self: NodeRef): SourceLabel {
  if (source.from === 'default') return { tone: 'default', text: 'default', link: null }
  const node = source.node ?? null
  if (node && node.id === self.id && node.type === self.type) {
    return { tone: 'own', text: 'set here', link: null }
  }
  const what = node ? `${node.type} ${source.node_name ?? ''}`.trim() : 'a parent'
  return { tone: 'inherited', text: `inherited from ${what}`, link: node }
}

export interface Names {
  credential(id: string): string
  destination(id: string): string
  schedule(id: string): string
}

export interface SettingRow {
  def: SettingDef
  /** The effective value as text, e.g. `60 s`. */
  effectiveText: string
  source: SourceLabel
  /** True when this node holds its own value for the field. */
  overridden: boolean
  /** The node's own value, if any. */
  own: unknown
  /** The effective raw value, to prefill the editor. */
  effectiveRaw: unknown
  note?: string
}

function sourced(e: EffectiveSettings, key: SettingKey): { source: Source; value?: unknown } {
  switch (key) {
    case 'timeout_secs':
      return { source: e.timeout_ms.source, value: e.timeout_ms.value / 1000 }
    case 'snmp_credential':
      return e.snmp_credential
    case 'ssh_credential':
      return e.ssh_credential
    case 'windows_credential':
      return e.windows_credential
    case 'radius_credential':
      return e.radius_credential
    case 'vsphere_credential':
      return e.vsphere_credential
    case 'tls_client_credential':
      return e.tls_client_credential
    case 'aws_credential':
      return e.aws_credential
    case 'kubernetes_credential':
      return e.kubernetes_credential
    case 'secret_credential':
      return e.secret_credential
    case 'login_credential':
      return e.login_credential
    default:
      return e[key]
  }
}

function describeValue(def: SettingDef, value: unknown, names: Names): string {
  switch (def.type) {
    case 'seconds':
      return typeof value === 'number' ? formatSeconds(value) : 'none'
    case 'count':
      return typeof value === 'number' ? String(value) : 'none'
    case 'credential':
      return typeof value === 'string' && value ? names.credential(value) : 'none'
    case 'notify': {
      const rules = Array.isArray(value)
        ? (value as { destination: string; on_warning?: boolean; schedule?: string | null }[])
        : []
      if (rules.length === 0) return 'nobody'
      return rules
        .map((r) => {
          const extra = [
            r.on_warning ? 'also on warning' : '',
            r.schedule ? `during ${names.schedule(r.schedule)}` : '',
          ].filter(Boolean)
          return names.destination(r.destination) + (extra.length ? ` (${extra.join(', ')})` : '')
        })
        .join(', ')
    }
    case 'schedule':
      return typeof value === 'string' && value ? names.schedule(value) : 'always monitored'
  }
}

export function settingRows(
  effective: EffectiveSettings,
  own: NodeSettings,
  self: NodeRef,
  names: Names,
): SettingRow[] {
  return SETTING_DEFS.map((def) => {
    const s = sourced(effective, def.key)
    const ownValue = (own as Record<string, unknown>)[def.key]
    const row: SettingRow = {
      def,
      effectiveText: describeValue(def, s.value, names),
      source: describeSource(s.source, self),
      overridden: ownValue !== undefined && ownValue !== null,
      own: ownValue ?? null,
      effectiveRaw: s.value ?? null,
    }
    if (def.key === 'timeout_secs' && effective.timeout_clamped) {
      row.note = 'Shortened to stay below the scan interval.'
    }
    return row
  })
}

/** The `settings` object of a PATCH: a value sets the override, `null` clears it. */
export function overridePatch(key: SettingKey, value: unknown): Record<string, unknown> {
  return { [key]: value }
}

export function clearPatch(key: SettingKey): Record<string, unknown> {
  return { [key]: null }
}

/**
 * Parses a numeric field; `null` when it is not an integer in range. A number input hands over a
 * number once it holds a valid one, and text otherwise, so both are accepted.
 */
export function parseWhole(value: string | number, def: SettingDef): number | null {
  const text = String(value).trim()
  if (!/^\d+$/.test(text)) return null
  const n = Number(text)
  if (def.min !== undefined && n < def.min) return null
  if (def.max !== undefined && n > def.max) return null
  return n
}
