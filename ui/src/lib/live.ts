/**
 * The connection state machine behind the live indicator. Pure: the store feeds it what the
 * EventSource did and carries out the effects it returns.
 */
import type { ServerEvent } from '@/api/types'

export type ConnState = 'idle' | 'connecting' | 'live' | 'reconnecting'

export interface LiveState {
  conn: ConnState
  /** Failed attempts since the last good connection. */
  attempts: number
  /** Whether a connection has ever been up, so a later open means we may have missed events. */
  everConnected: boolean
}

export type LiveInput = 'start' | 'open' | 'error' | 'stop'

export type LiveEffect = 'connect' | 'refetch'

export interface LiveStep {
  state: LiveState
  effects: LiveEffect[]
  /** When `connect` is wanted after a failure: wait this long first. */
  delayMs: number
}

export const INITIAL: LiveState = { conn: 'idle', attempts: 0, everConnected: false }

/**
 * The server sends its response headers together with the first event or keep-alive, up to 15
 * seconds after the request. A connection that has not failed within this time is taken to be up;
 * the browser's own `open` then changes nothing.
 */
export const ASSUME_OPEN_MS = 2000

export const BACKOFF_BASE_MS = 1000
export const BACKOFF_MAX_MS = 30000

export function backoff(attempts: number): number {
  return Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2 ** Math.max(0, attempts - 1))
}

export function step(state: LiveState, input: LiveInput): LiveStep {
  switch (input) {
    case 'start':
      return {
        state: { ...state, conn: 'connecting', attempts: 0 },
        effects: ['connect'],
        delayMs: 0,
      }
    case 'open':
      return {
        state: { conn: 'live', attempts: 0, everConnected: true },
        // Events sent while we were away are gone: fetch everything again. That includes the
        // first open, because pages load their data while the stream is still connecting.
        // Opening an already-live connection (the late real `open` after an assumed one)
        // changes nothing.
        effects: state.conn !== 'live' ? ['refetch'] : [],
        delayMs: 0,
      }
    case 'error': {
      const attempts = state.attempts + 1
      return {
        state: { ...state, conn: 'reconnecting', attempts },
        effects: ['connect'],
        delayMs: backoff(attempts),
      }
    }
    case 'stop':
      return { state: { ...INITIAL }, effects: [], delayMs: 0 }
  }
}

export type LiveMessage = ServerEvent | { type: 'reconnected' }

/**
 * Whether the message means "what you hold may be stale: load it again". A change of the
 * caller's access is one: what they hold may include objects they can no longer see.
 */
export function needsFullRefetch(m: LiveMessage): boolean {
  return m.type === 'resync' || m.type === 'reconnected' || m.type === 'access_changed'
}

export const EVENT_TYPES: ServerEvent['type'][] = [
  'tree_changed',
  'settings_changed',
  'sensor_status_changed',
  'incident_opened',
  'incident_changed',
  'incident_closed',
  'delivery_status_changed',
  'discovery_progress',
  'resync',
  'probe_changed',
  'access_changed',
  'maintenance_session_changed',
]
