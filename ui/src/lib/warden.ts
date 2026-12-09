/**
 * Presentation of the Warden: the modes, the states of a maintenance session, and the form
 * model of a playbook. Pure; the panels and the incident page use it.
 */
import type {
  HarnessKind,
  MaintenanceSession,
  Playbook,
  PlaybookAction,
  SessionState,
  WardenMode,
  WardenPolicy,
} from '@/api/types'
import { formatDuration } from './format'
import type { Level } from './status'

export const MODES: { value: WardenMode; label: string; hint: string }[] = [
  { value: 'off', label: 'Off', hint: 'No session is created.' },
  { value: 'report', label: 'Report', hint: 'Read-only diagnostics and a written report.' },
  {
    value: 'propose',
    label: 'Propose',
    hint: 'A report and at most one playbook action, which a person approves or rejects.',
  },
  {
    value: 'fix',
    label: 'Fix',
    hint: 'Playbook actions marked automatic run at once; any other is proposed.',
  },
]

export const HARNESSES: { value: HarnessKind; label: string }[] = [
  { value: 'claude', label: 'Claude Code' },
  { value: 'codex', label: 'Codex' },
]

export function modeLabel(m: WardenMode): string {
  return MODES.find((x) => x.value === m)?.label ?? m
}

export function harnessLabel(h: string): string {
  return HARNESSES.find((x) => x.value === h)?.label ?? h
}

/** The policy in words, for the read-only view and the settings row. */
export function policyText(
  p: WardenPolicy | null | undefined,
  playbookName: (id: string) => string,
): string {
  if (!p || p.mode === 'off') return 'Off'
  const parts = [modeLabel(p.mode)]
  if (p.playbook) parts.push(`playbook ${playbookName(p.playbook)}`)
  else if (p.mode !== 'report') parts.push('no playbook, so it only reports')
  parts.push(p.harness ? harnessLabel(p.harness) : 'first harness the Warden has')
  parts.push(delayText(p.start_delay_secs ?? DEFAULT_START_DELAY_SECS))
  return parts.join(', ')
}

/** The start delay the server applies when a policy does not give one. */
export const DEFAULT_START_DELAY_SECS = 300
/** The longest start delay the server accepts, in seconds: a day. */
export const MAX_START_DELAY_SECS = 86400

/** When a session starts, in words: how long an incident must stay open first. */
export function delayText(secs: number): string {
  return secs > 0 ? `starts after ${formatDuration(secs)} open` : 'starts at once'
}

const STATE_TEXT: Record<SessionState, string> = {
  queued: 'Queued',
  running: 'Running',
  awaiting_approval: 'Waiting for approval',
  approved: 'Approved',
  executing: 'Carrying out the action',
  finished: 'Finished',
  failed: 'Failed',
  expired: 'Expired',
  cancelled: 'Cancelled',
  rejected: 'Rejected',
}

export function stateLabel(s: SessionState): string {
  return STATE_TEXT[s]
}

export function stateLevel(s: SessionState): Level {
  switch (s) {
    case 'finished':
      return 'up'
    case 'failed':
      return 'down'
    case 'awaiting_approval':
    case 'expired':
      return 'warning'
    case 'cancelled':
    case 'rejected':
      return 'unknown'
    default:
      return 'unknown'
  }
}

/** No further step can follow: mirrors `SessionState::is_terminal` in the model. */
export function isTerminal(s: SessionState): boolean {
  return (
    s === 'finished' || s === 'failed' || s === 'expired' || s === 'cancelled' || s === 'rejected'
  )
}

const OUTCOME_TEXT: Record<string, string> = {
  reported: 'Report only',
  proposed: 'Action proposed',
  fixed: 'Fixed: the incident closed',
  not_fixed: 'Not fixed: the incident is still open',
}

export function outcomeLabel(o: string | null | undefined): string {
  return o ? (OUTCOME_TEXT[o] ?? o) : ''
}

/** What an action does, in one line: the unit and verb, or the fixed command. */
export function describeAction(a: PlaybookAction): string {
  switch (a.kind) {
    case 'restart_unit':
      return `restart ${a.unit}`
    case 'reload_unit':
      return `reload ${a.unit}`
    case 'start_unit':
      return `start ${a.unit}`
    case 'command':
      return a.command
  }
}

/** The proposed action as the session's playbook defines it, if it still names it. */
export function proposedAction(s: MaintenanceSession): PlaybookAction | undefined {
  const id = s.proposal?.action
  return id ? s.playbook?.actions?.find((a) => a.id === id) : undefined
}

// The playbook form ------------------------------------------------------------------------------

export type ActionKindName = PlaybookAction['kind']

export const ACTION_KINDS: { value: ActionKindName; label: string }[] = [
  { value: 'restart_unit', label: 'Restart a unit' },
  { value: 'reload_unit', label: 'Reload a unit' },
  { value: 'start_unit', label: 'Start a unit' },
  { value: 'command', label: 'Run a fixed command' },
]

export interface ActionForm {
  id: string
  title: string
  role: string
  kind: ActionKindName
  /** The unit name, or the command line for `command`. */
  target: string
  auto: boolean
}

export interface PlaybookForm {
  name: string
  body: string
  hosts: { role: string; device: string }[]
  /** One absolute path per line. */
  logPaths: string
  actions: ActionForm[]
}

export function blankPlaybookForm(): PlaybookForm {
  return { name: '', body: '', hosts: [], logPaths: '', actions: [] }
}

export function formFromPlaybook(p: Playbook): PlaybookForm {
  return {
    name: p.name,
    body: p.body ?? '',
    hosts: (p.hosts ?? []).map((h) => ({ role: h.role, device: h.device })),
    logPaths: (p.log_paths ?? []).join('\n'),
    actions: (p.actions ?? []).map((a) => ({
      id: a.id,
      title: a.title,
      role: a.role,
      kind: a.kind,
      target: a.kind === 'command' ? a.command : a.unit,
      auto: Boolean(a.auto),
    })),
  }
}

function actionFromForm(a: ActionForm): PlaybookAction {
  const base = { id: a.id.trim(), title: a.title.trim(), role: a.role, auto: a.auto }
  return a.kind === 'command'
    ? { ...base, kind: 'command', command: a.target.trim() }
    : { ...base, kind: a.kind, unit: a.target.trim() }
}

export function playbookFromForm(f: PlaybookForm): Playbook {
  return {
    name: f.name.trim(),
    body: f.body,
    hosts: f.hosts.map((h) => ({ role: h.role.trim(), device: h.device })),
    log_paths: f.logPaths
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean),
    actions: f.actions.map(actionFromForm),
  }
}

/** The roles an action may run on: the incident's own device, then the playbook's hosts. */
export function rolesOf(f: PlaybookForm): string[] {
  return ['incident', ...f.hosts.map((h) => h.role.trim()).filter(Boolean)]
}

export const PLAYBOOK_LIMITS = {
  bodyBytes: 32 * 1024,
  hosts: 16,
  logPaths: 32,
  actions: 32,
  commandChars: 512,
  nameChars: 120,
}
