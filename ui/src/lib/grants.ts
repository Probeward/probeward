/** How grants are shown: where they sit, and where they came from. Pure. */
import type { Action, Grant, GrantNode } from '@/api/types'
import { ACTION_LABELS } from '@/lib/access'

const NODE_ROUTES: Record<string, string> = {
  probe: 'probe',
  group: 'group',
  device: 'device',
}

/** The page of the node a grant sits on; `null` for the root, which has no page. */
export function grantTarget(g: {
  node: GrantNode
}): { name: string; params: { id: string } } | null {
  const name = NODE_ROUTES[g.node.kind]
  return name && g.node.id ? { name, params: { id: g.node.id } } : null
}

export function grantSourceText(g: Grant): string {
  switch (g.source) {
    case 'global':
      return 'From their global role (Settings, Users).'
    case 'oidc':
      return `From the sign-in provider's group ${g.oidc_group ?? ''}; it follows their membership at each login.`
    default:
      return 'Given by an administrator.'
  }
}

/** One line on how a grant reaches a node, for the Access panel. */
export function viaText(v: { grant: Grant; inherited: boolean }): string {
  const on = v.grant.node.kind === 'root' ? 'the whole tree' : v.grant.node_name
  return v.inherited ? `inherited from ${on}` : 'granted here'
}

/** Where a token works, in words. `nameOf` finds a node's name in the visible tree. */
export function tokenReach(
  t: { scope: { kind: string; id?: string | null }; actions?: readonly Action[] | null },
  nameOf: (kind: string, id: string) => string | null,
): string {
  const k = t.scope.kind
  const where =
    k === 'all'
      ? 'everything its owner can reach'
      : k === 'gone'
        ? 'nothing: its node was deleted'
        : `${(t.scope.id && nameOf(k, t.scope.id)) || `a ${k} you cannot see`} and below`
  const only = t.actions?.length
    ? `, only ${t.actions.map((a) => ACTION_LABELS[a].toLowerCase()).join(', ')}`
    : ''
  return `${where}${only}`
}
