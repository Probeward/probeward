import type { ProbeConnection } from '@/api/types'
import type { Level } from './status'

/**
 * How a remote probe's connection is shown. A probe that is not reporting leaves its sensors
 * unknown, not down, so the badge uses the same level. The local probe has no badge.
 */
export function connectionView(c: ProbeConnection): { level: Level; label: string } | null {
  switch (c) {
    // A probe shown only as the path to a branch: its connection is not the caller's business.
    case 'hidden':
    case 'local':
      return null
    case 'connected':
      return { level: 'up', label: 'Connected' }
    case 'disconnected':
      return { level: 'unknown', label: 'Not reporting' }
    case 'not_paired':
      return { level: 'unknown', label: 'Waiting to pair' }
    case 'refused':
      return { level: 'failure', label: 'Refused' }
    case 'revoked':
      return { level: 'failure', label: 'Revoked' }
  }
}
