import { useRouter } from 'vue-router'
import { api } from '@/api/client'
import { discoveryOrigin } from './discovery'
import {
  describeDeletePreview,
  rememberVersion,
  versionFor,
  type ActionId,
  type ActionSubject,
} from './nodeActions'
import { useConfirmStore } from '@/stores/confirm'
import { useDialogsStore, type Target } from '@/stores/dialogs'
import { useToastStore } from '@/stores/toast'
import { useTreeStore } from '@/stores/tree'
import type { BuiltTree, NodeType, TreeNode } from './treeModel'

export interface ActionTarget extends Target {
  /** Sensors only. */
  openIncidentId?: string | null
  /** Where a new child would go, for probes and groups. */
  asParent?: { type: 'probe' | 'group'; id: string }
}

/** What the menus need to know about a tree node to list its actions. */
export function subjectOf(n: TreeNode, tree: BuiltTree | null): ActionSubject {
  return {
    kind: n.kind,
    paused: n.paused,
    actions: n.data.actions,
    sensorKind: n.kind === 'sensor' ? n.data.kind : undefined,
    simulated: n.kind === 'sensor' ? Boolean(n.data.status?.simulated) : false,
    hasOpenIncident: n.kind === 'sensor' ? Boolean(n.data.status?.open_incident_id) : false,
    discoverable: n.kind === 'device' && discoveryOrigin(tree, n.id) !== null,
  }
}

/** What an action on a tree node acts on. */
export function targetOf(n: TreeNode): ActionTarget {
  return {
    kind: n.kind,
    id: n.id,
    name: n.name,
    version: n.data.version,
    openIncidentId: n.kind === 'sensor' ? n.data.status?.open_incident_id : null,
    asParent: n.kind === 'probe' || n.kind === 'group' ? { type: n.kind, id: n.id } : undefined,
  }
}

const ROUTE: Record<NodeType, string> = {
  probe: 'probe',
  group: 'group',
  device: 'device',
  sensor: 'sensor',
}

/** Runs a node action from any menu or page. Errors become toasts. */
export function useNodeActions() {
  const router = useRouter()
  const dialogs = useDialogsStore()
  const toast = useToastStore()
  const confirm = useConfirmStore()
  const tree = useTreeStore()

  async function guarded<T>(fn: () => Promise<T>, done?: string): Promise<T | undefined> {
    try {
      const r = await fn()
      if (done) toast.success(done)
      return r
    } catch (e) {
      toast.fail(e)
      return undefined
    }
  }

  async function del(t: ActionTarget) {
    const preview = await guarded(() =>
      api.get('/api/v1/nodes/{kind}/{id}/delete-preview', { path: { kind: t.kind, id: t.id } }),
    )
    if (!preview) return
    const ok = await confirm.ask({
      title: `Delete ${t.kind} ${t.name}?`,
      message: 'This cannot be undone. It will remove:',
      details: describeDeletePreview(preview),
      confirmLabel: 'Delete',
      destructive: true,
    })
    if (!ok) return
    const done = await guarded(
      () =>
        api.delete('/api/v1/nodes/{kind}/{id}', {
          path: { kind: t.kind, id: t.id },
          query: { version: t.version },
        }),
      `Deleted ${t.kind} ${t.name}.`,
    )
    if (done) {
      await tree.fetch()
      if (router.currentRoute.value.path.includes(t.id)) await router.replace({ name: 'tree' })
    }
  }

  async function run(action: ActionId, t: ActionTarget): Promise<void> {
    switch (action) {
      case 'open':
        await router.push({ name: ROUTE[t.kind], params: { id: t.id } })
        return
      case 'scan_now':
        await guarded(
          () => api.post('/api/v1/sensors/{id}/scan-now', undefined, { path: { id: t.id } }),
          `Scan requested for ${t.name}.`,
        )
        return
      case 'acknowledge':
        dialogs.open({ type: 'acknowledge', sensorId: t.id, label: t.name })
        return
      case 'simulate':
        await guarded(
          () => api.post('/api/v1/sensors/{id}/simulate-error', undefined, { path: { id: t.id } }),
          `Simulating an error on ${t.name}.`,
        )
        return
      case 'clear_simulation':
        await guarded(
          () =>
            api.post('/api/v1/sensors/{id}/clear-simulation', undefined, { path: { id: t.id } }),
          `Cleared the simulated error on ${t.name}.`,
        )
        return
      case 'pause':
        dialogs.open({ type: 'pause', target: t })
        return
      case 'resume':
        if (
          await guarded(async () => {
            const r = await api.post(
              '/api/v1/nodes/{kind}/{id}/resume',
              { version: versionFor(t) },
              { path: { kind: t.kind, id: t.id } },
            )
            rememberVersion(t.kind, t.id, r.version)
            return r
          }, `Resumed ${t.name}.`)
        ) {
          await tree.fetch()
        }
        return
      case 'add_group':
        if (t.asParent) dialogs.open({ type: 'create_group', parent: t.asParent })
        return
      case 'add_device':
        if (t.asParent) dialogs.open({ type: 'create_device', parent: t.asParent })
        return
      case 'add_sensor':
        dialogs.open({ type: 'create_sensor', deviceId: t.id, deviceName: t.name })
        return
      case 'import_mib':
        dialogs.open({ type: 'mib_import', deviceId: t.id, deviceName: t.name })
        return
      case 'discover':
        await router.push({ name: 'discovery', query: { device: t.id } })
        return
      case 'move':
        dialogs.open({ type: 'move', target: t })
        return
      case 'export':
        dialogs.open({ type: 'export', kind: t.kind, id: t.id, name: t.name })
        return
      case 'import':
        dialogs.open({ type: 'import', under: { id: t.id, name: t.name } })
        return
      case 'delete':
        await del(t)
        return
    }
  }

  return { run }
}
