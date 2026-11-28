/**
 * What the signed-in user may do, as the API says. The UI never works this out from a role:
 * every node in the tree and every node page carries the caller's actions there, and the
 * session carries the actions on the root (the global pages). The API checks again anyway;
 * this only decides what to offer.
 */
import type { Action, Role } from '@/api/types'

export const ACTIONS: readonly Action[] = ['read', 'control', 'configure', 'manage', 'administer']

/** The actions of a role on a node below the root (`administer` only comes with the root). */
export const ROLE_ACTIONS: Record<Role, readonly Action[]> = {
  viewer: ['read'],
  operator: ['read', 'control', 'configure'],
  admin: ['read', 'control', 'configure', 'manage'],
}

export function has(list: readonly Action[] | null | undefined, a: Action): boolean {
  return list?.includes(a) ?? false
}

export const ACTION_LABELS: Record<Action, string> = {
  read: 'See',
  control: 'Use controls',
  configure: 'Change configuration',
  manage: 'Manage access',
  administer: 'Administer Probeward',
}

export const ROLE_LABELS: Record<Role, string> = {
  viewer: 'Viewer',
  operator: 'Operator',
  admin: 'Admin',
}

/** What a role means, in a sentence, for the Access panel and the grant dialog. */
export const ROLE_MEANING: Record<Role, string> = {
  viewer: 'sees the node and everything below it',
  operator: 'also uses the controls and changes the monitoring configuration below it',
  admin: 'also decides who has access to it',
}
