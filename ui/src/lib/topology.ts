/** Pure helpers for the Topology page: scopes, wording and which proposals may be accepted. */
import type { TopologyProposal, TopologyScan } from '@/api/types'
import type { ProbeNode, TreeNode } from '@/lib/treeModel'

export interface ScopeOption {
  /** `probe:<id>` or `group:<id>`. */
  value: string
  label: string
  probeId: string
  groupId: string | null
}

/**
 * The places a scan can cover: the local probe, and every group under it. Scans run on the
 * server, so a remote probe is not offered.
 */
export function scopeOptions(roots: readonly ProbeNode[]): ScopeOption[] {
  const out: ScopeOption[] = []
  for (const probe of roots) {
    if (!probe.data.is_local) continue
    out.push({
      value: `probe:${probe.id}`,
      label: 'Every device of the local probe',
      probeId: probe.id,
      groupId: null,
    })
    const walk = (nodes: readonly TreeNode[], trail: string[]) => {
      for (const n of nodes) {
        if (n.kind !== 'group') continue
        const here = [...trail, n.name]
        out.push({
          value: `group:${n.id}`,
          label: here.join(' / '),
          probeId: probe.id,
          groupId: n.id,
        })
        walk(n.children, here)
      }
    }
    walk(probe.children, [])
  }
  return out
}

export interface ScopeDevice {
  id: string
  name: string
  address: string
}

/** The devices a scope covers, by name: what the operator may name as the root. */
export function devicesInScope(roots: readonly ProbeNode[], scope: ScopeOption): ScopeDevice[] {
  const out: ScopeDevice[] = []
  const collect = (nodes: readonly TreeNode[]) => {
    for (const n of nodes) {
      if (n.kind === 'device') out.push({ id: n.id, name: n.name, address: n.data.address })
      else if (n.kind === 'group') collect(n.children)
    }
  }
  for (const probe of roots) {
    if (probe.id !== scope.probeId) continue
    if (scope.groupId === null) collect(probe.children)
    else {
      const find = (nodes: readonly TreeNode[]): TreeNode | undefined => {
        for (const n of nodes) {
          if (n.kind === 'group' && n.id === scope.groupId) return n
          const inner = n.kind === 'group' ? find(n.children) : undefined
          if (inner) return inner
        }
        return undefined
      }
      const group = find(probe.children)
      if (group) collect(group.children)
    }
  }
  return out.sort((a, b) => a.name.localeCompare(b.name, 'en', { numeric: true }))
}

/** The newest scan of exactly this scope (a group scan is not a scan of its probe). */
export function latestFor(scans: readonly TopologyScan[], scope: ScopeOption): TopologyScan | null {
  return (
    scans.find((s) => s.probe_id === scope.probeId && (s.group_id ?? null) === scope.groupId) ??
    null
  )
}

export const PROTOCOL_LABEL: Record<string, string> = {
  lldp: 'LLDP',
  cdp: 'CDP',
  mac_table: 'MAC table',
}

export const CONFIDENCE_LABEL: Record<string, string> = {
  high: 'High',
  medium: 'Medium',
  low: 'Low',
}

export const CURRENT_LABEL: Record<string, string> = {
  none: 'None',
  this_parent: 'Already this parent',
  different: 'Set by hand, different',
  gone: 'No longer exists',
}

/** Where the link is, in words: the parent's port and, when known, the device's own. */
export function evidenceText(p: TopologyProposal): string {
  if (!p.parent_port) return ''
  const own = p.child_port ? `, its port ${p.child_port}` : ''
  return `port ${p.parent_port} on ${p.parent_name ?? 'the parent'}${own}`
}

export function hasParent(p: TopologyProposal): boolean {
  return Boolean(p.parent_id)
}

/** Why a proposal cannot be accepted now, or `null` when it can. */
export function whyNotAcceptable(p: TopologyProposal): string | null {
  if (!p.parent_id) return 'No parent was proposed.'
  if (p.current === 'gone') return 'The device or its parent no longer exists.'
  if (p.current === 'this_parent') return 'This dependency is already set.'
  if (!p.parent_has_master_check) {
    return `${p.parent_name ?? 'The parent'} has no master check, so there is nothing to depend on.`
  }
  return null
}

export function isActiveScan(s: Pick<TopologyScan, 'status'> | null | undefined): boolean {
  return s?.status === 'queued' || s?.status === 'running'
}
