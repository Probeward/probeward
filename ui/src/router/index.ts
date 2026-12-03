import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'
import { setUnauthenticatedHandler } from '@/api/client'
import type { Role } from '@/api/types'
import { useSessionStore } from '@/stores/session'

declare module 'vue-router' {
  interface RouteMeta {
    public?: boolean
    minRole?: Role
    title?: string
  }
}

const routes: RouteRecordRaw[] = [
  {
    path: '/setup',
    name: 'setup',
    component: () => import('@/views/auth/SetupView.vue'),
    meta: { public: true, title: 'First-run setup' },
  },
  {
    path: '/login',
    name: 'login',
    component: () => import('@/views/auth/LoginView.vue'),
    meta: { public: true, title: 'Log in' },
  },
  {
    path: '/',
    component: () => import('@/components/shell/AppShell.vue'),
    children: [
      { path: '', redirect: { name: 'tree' } },
      {
        path: 'tree',
        name: 'tree',
        component: () => import('@/views/tree/TreeView.vue'),
        meta: { title: 'Tree' },
      },
      {
        path: 'probes/:id',
        name: 'probe',
        component: () => import('@/views/nodes/ProbeView.vue'),
        props: true,
      },
      {
        path: 'groups/:id',
        name: 'group',
        component: () => import('@/views/nodes/GroupView.vue'),
        props: true,
      },
      {
        path: 'devices/:id',
        name: 'device',
        component: () => import('@/views/nodes/DeviceView.vue'),
        props: true,
      },
      {
        path: 'sensors/:id',
        name: 'sensor',
        component: () => import('@/views/nodes/SensorView.vue'),
        props: true,
      },
      {
        path: 'alarms',
        name: 'alarms',
        component: () => import('@/views/alarms/AlarmsView.vue'),
        meta: { title: 'Alarms' },
      },
      {
        path: 'alarms/:id',
        name: 'alarm',
        component: () => import('@/views/alarms/IncidentView.vue'),
        props: true,
      },
      {
        path: 'anomalies',
        name: 'anomalies',
        component: () => import('@/views/anomalies/AnomaliesView.vue'),
        meta: { title: 'Anomalies' },
      },
      {
        path: 'timeline',
        name: 'timeline',
        component: () => import('@/views/timeline/TimelineView.vue'),
        meta: { title: 'Timeline' },
      },
      {
        path: 'discovery',
        name: 'discovery',
        component: () => import('@/views/discovery/DiscoveryView.vue'),
        meta: { title: 'Discovery' },
      },
      {
        path: 'discovery/:id',
        name: 'discovery-job',
        component: () => import('@/views/discovery/DiscoveryJobView.vue'),
        props: true,
      },
      {
        path: 'topology',
        name: 'topology',
        component: () => import('@/views/topology/TopologyView.vue'),
        meta: { title: 'Topology' },
      },
      {
        path: 'account',
        name: 'account',
        component: () => import('@/views/account/AccountView.vue'),
        meta: { title: 'Account' },
      },
      {
        path: 'settings',
        component: () => import('@/views/settings/SettingsView.vue'),
        // Settings are global: they need at least a viewer's role on the whole tree.
        meta: { minRole: 'viewer' },
        children: [
          { path: '', redirect: { name: 'settings-credentials' } },
          {
            path: 'credentials',
            name: 'settings-credentials',
            component: () => import('@/views/settings/CredentialsPanel.vue'),
            meta: { title: 'Credentials' },
          },
          {
            path: 'destinations',
            name: 'settings-destinations',
            component: () => import('@/views/settings/DestinationsPanel.vue'),
            meta: { title: 'Notification destinations' },
          },
          {
            path: 'global',
            name: 'settings-global',
            component: () => import('@/views/settings/GlobalPanel.vue'),
            meta: { title: 'Global settings' },
          },
          {
            path: 'users',
            name: 'settings-users',
            component: () => import('@/views/settings/UsersPanel.vue'),
            meta: { title: 'Users', minRole: 'admin' },
          },
          {
            path: 'audit',
            name: 'settings-audit',
            component: () => import('@/views/settings/AuditPanel.vue'),
            meta: { title: 'Audit log', minRole: 'admin' },
          },
          {
            path: 'system',
            name: 'settings-system',
            component: () => import('@/views/settings/SystemPanel.vue'),
            meta: { title: 'System status' },
          },
          {
            path: 'probes',
            name: 'settings-probes',
            component: () => import('@/views/settings/ProbesPanel.vue'),
            meta: { title: 'Probes' },
          },
          {
            path: 'wardens',
            name: 'settings-wardens',
            component: () => import('@/views/settings/WardensPanel.vue'),
            meta: { title: 'Wardens', minRole: 'admin' },
          },
          {
            path: 'playbooks',
            name: 'settings-playbooks',
            component: () => import('@/views/settings/PlaybooksPanel.vue'),
            meta: { title: 'Playbooks', minRole: 'admin' },
          },
          {
            path: 'schedules',
            name: 'settings-schedules',
            component: () => import('@/views/settings/SchedulesPanel.vue'),
            meta: { title: 'Schedules' },
          },
          {
            path: 'files',
            name: 'settings-files',
            component: () => import('@/views/settings/FilesPanel.vue'),
            meta: { title: 'Configuration files', minRole: 'admin' },
          },
          {
            path: 'sso',
            name: 'settings-sso',
            component: () => import('@/views/settings/SsoPanel.vue'),
            meta: { title: 'Single sign-on', minRole: 'admin' },
          },
        ],
      },
      {
        path: ':rest(.*)*',
        name: 'not-found',
        component: () => import('@/views/NotFoundView.vue'),
        meta: { title: 'Not found' },
      },
      {
        path: 'maintenance',
        name: 'maintenance',
        component: () => import('@/views/maintenance/MaintenanceView.vue'),
        meta: { title: 'Maintenance' },
      },
    ],
  },
]

export const router = createRouter({ history: createWebHistory(), routes })

router.beforeEach(async (to) => {
  const session = useSessionStore()
  if (session.state === 'unknown') {
    try {
      await session.load()
    } catch {
      // The server could not be reached; let the page show its own error state.
      return true
    }
  }
  if (session.state === 'setup') return to.name === 'setup' ? true : { name: 'setup' }
  if (to.name === 'setup') return { name: session.isAuthenticated ? 'tree' : 'login' }
  if (!session.isAuthenticated) {
    if (to.meta.public) return true
    const next = to.fullPath === '/' || to.fullPath === '/tree' ? undefined : to.fullPath
    return { name: 'login', query: next ? { next } : {} }
  }
  if (to.meta.public)
    return typeof to.query.next === 'string' && safeNext(to.query.next)
      ? to.query.next
      : { name: 'tree' }
  const need = to.meta.minRole
  // A user without a global role has grants only on parts of the tree: no global page is theirs.
  if (need && !session.can(need)) return { name: 'tree' }
  return true
})

router.afterEach((to) => {
  document.title = to.meta.title ? `${to.meta.title} - Probeward` : 'Probeward'
})

/** Only same-origin paths are accepted as a post-login target. */
export function safeNext(next: string): boolean {
  return next.startsWith('/') && !next.startsWith('//') && !next.startsWith('/\\')
}

setUnauthenticatedHandler((target) => {
  const session = useSessionStore()
  session.expire()
  const current = router.currentRoute.value
  if (current.meta.public) return
  void router.replace({
    name: 'login',
    query: target && target !== '/' && safeNext(target) ? { next: target } : {},
  })
})
