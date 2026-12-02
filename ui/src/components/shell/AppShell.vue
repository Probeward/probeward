<script setup lang="ts">
import { computed, defineAsyncComponent, onBeforeUnmount, onMounted, watch } from 'vue'
import { RouterLink, RouterView, useRoute } from 'vue-router'
import {
  Bell,
  FolderTree,
  History,
  PanelLeftClose,
  PanelLeftOpen,
  Network,
  Radar,
  Settings,
  TrendingUp,
  TriangleAlert,
  Wrench,
} from '@lucide/vue'
import CommunityLinks from '@/components/shell/CommunityLinks.vue'
import { useAlarmsStore } from '@/stores/alarms'
import { useAnomaliesStore } from '@/stores/anomalies'
import { useCatalogStore } from '@/stores/catalog'
import { useLayoutStore } from '@/stores/layout'
import { useLiveStore } from '@/stores/live'
import { useMaintenanceStore } from '@/stores/maintenance'
import { useSystemStore } from '@/stores/system'
import { useTreeStore } from '@/stores/tree'
import { useSessionStore } from '@/stores/session'
import { useToastStore } from '@/stores/toast'
import { api } from '@/api/client'
import AppButton from '@/components/ui/AppButton.vue'
import { useSubmit } from '@/lib/useSubmit'
import DialogHost from '@/components/dialogs/DialogHost.vue'
import LiveIndicator from './LiveIndicator.vue'
import ThemeToggle from './ThemeToggle.vue'
import UserMenu from './UserMenu.vue'

const layout = useLayoutStore()
const live = useLiveStore()
const tree = useTreeStore()
const alarms = useAlarmsStore()
const anomalies = useAnomaliesStore()
const system = useSystemStore()
const catalog = useCatalogStore()
const session = useSessionStore()
const maintenance = useMaintenanceStore()
const route = useRoute()
const toast = useToastStore()

onMounted(() => {
  tree.start()
  alarms.start()
  anomalies.start()
  system.start()
  catalog.start()
  maintenance.start()
  live.start()
})

onBeforeUnmount(() => {
  live.stop()
  tree.reset()
  alarms.reset()
  anomalies.reset()
  system.reset()
  catalog.reset()
  maintenance.reset()
})

const nav = computed(() =>
  [
    {
      to: '/tree',
      label: 'Tree',
      icon: FolderTree,
      match: ['/tree', '/probes', '/groups', '/devices', '/sensors'],
    },
    { to: '/alarms', label: 'Alarms', icon: Bell, match: ['/alarms'], count: alarms.openCount },
    {
      to: '/anomalies',
      label: 'Anomalies',
      icon: TrendingUp,
      match: ['/anomalies'],
      count: anomalies.count,
      tone: 'anomaly',
    },
    { to: '/timeline', label: 'Timeline', icon: History, match: ['/timeline'] },
    { to: '/discovery', label: 'Discovery', icon: Radar, match: ['/discovery'] },
    { to: '/topology', label: 'Topology', icon: Network, match: ['/topology'] },
    { to: '/settings', label: 'Settings', icon: Settings, match: ['/settings'], global: true },
    { to: '/maintenance', label: 'Maintenance', icon: Wrench, match: ['/maintenance'] },
  ].filter((n) => !n.global || session.can('viewer')),
)

watch(
  () => route.path,
  () => layout.closeIfNarrow(),
)

const isActive = (match: string[]) =>
  match.some((m) => route.path === m || route.path.startsWith(m + '/'))

const heartbeatWarning = computed(
  () => system.status?.heartbeat_missing === true && !system.status.heartbeat_warning_dismissed,
)
const dismissal = useSubmit()
async function dismissHeartbeatWarning() {
  const r = await dismissal.run(() =>
    api.patch('/api/v1/settings', { heartbeat_warning_dismissed: true }),
  )
  if (!r) return toast.fail(dismissal.error.value)
  system.settings = r
  await system.fetchStatus()
}
const runtimeDown = computed(
  () =>
    system.status !== null && (!system.status.runtime.attached || !system.status.runtime.healthy),
)
// The alarms page shows the same deliveries in full, so the banner would only repeat it.
const deliveryTrouble = computed(() => (route.name === 'alarms' ? 0 : alarms.attention.length))
// The demo mode of the development server (dev/demoServer.ts). The condition is false in a
// build, so the label is left out of it altogether.
const DemoLabel =
  import.meta.env.DEV && import.meta.env.MODE === 'demo'
    ? defineAsyncComponent(() => import('./DemoLabel.vue'))
    : null
</script>

<template>
  <div class="bg-background flex h-screen overflow-hidden">
    <a
      href="#main"
      class="bg-primary text-primary-foreground sr-only z-[70] rounded px-3 py-1.5 focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
    >
      Skip to content
    </a>
    <aside
      class="bg-sidebar border-sidebar-border flex shrink-0 flex-col border-r transition-[width]"
      :class="layout.collapsed ? 'w-sidebar-collapsed' : 'w-sidebar'"
      aria-label="Sidebar"
    >
      <div class="border-sidebar-border flex h-header items-center gap-2 border-b px-3.5">
        <img src="/favicon.svg" alt="" class="size-5 shrink-0" />
        <span v-if="!layout.collapsed" class="font-semibold tracking-tight">Probeward</span>
      </div>
      <nav class="flex-1 space-y-0.5 p-2" aria-label="Main">
        <RouterLink
          v-for="n in nav"
          :key="n.to"
          :to="n.to"
          class="text-sidebar-foreground hover:bg-sidebar-accent flex items-center gap-2.5 rounded-md px-2.5 py-1.5"
          :class="isActive(n.match) ? 'bg-sidebar-accent font-medium' : 'text-muted-foreground'"
          :aria-current="isActive(n.match) ? 'page' : undefined"
          :title="layout.collapsed ? n.label : undefined"
        >
          <component :is="n.icon" class="size-4 shrink-0" aria-hidden="true" />
          <span v-if="!layout.collapsed" class="flex-1">{{ n.label }}</span>
          <span v-else class="sr-only">{{ n.label }}</span>
          <span
            v-if="n.count && !layout.collapsed"
            class="rounded-full px-1.5 font-mono text-[0.85rem]"
            :class="
              n.tone === 'anomaly'
                ? 'bg-status-anomaly/15 text-status-anomaly'
                : 'bg-status-down/15 text-status-down'
            "
            :data-testid="n.tone === 'anomaly' ? 'nav-anomaly-count' : 'nav-alarm-count'"
          >
            {{ n.count }}
          </span>
        </RouterLink>
      </nav>
      <CommunityLinks variant="sidebar" :collapsed="layout.collapsed" />
      <button
        class="text-muted-foreground hover:bg-sidebar-accent hover:text-foreground m-2 flex items-center gap-2.5 rounded-md px-2.5 py-1.5"
        :aria-label="layout.collapsed ? 'Expand the sidebar' : 'Collapse the sidebar'"
        :aria-expanded="!layout.collapsed"
        @click="layout.toggleSidebar()"
      >
        <PanelLeftOpen v-if="layout.collapsed" class="size-4" aria-hidden="true" />
        <PanelLeftClose v-else class="size-4" aria-hidden="true" />
        <span v-if="!layout.collapsed">Collapse</span>
      </button>
    </aside>

    <div class="flex min-w-0 flex-1 flex-col">
      <header
        class="bg-header border-border flex h-header shrink-0 items-center gap-4 border-b px-4"
      >
        <nav aria-label="Breadcrumb" class="min-w-0 flex-1">
          <ol class="flex items-center gap-1.5 overflow-hidden whitespace-nowrap">
            <li v-for="(c, i) in layout.crumbs" :key="i" class="flex min-w-0 items-center gap-1.5">
              <span v-if="i > 0" class="text-muted-foreground" aria-hidden="true">/</span>
              <RouterLink
                v-if="c.to && i < layout.crumbs.length - 1"
                :to="c.to"
                class="text-muted-foreground hover:text-foreground truncate"
              >
                {{ c.label }}
              </RouterLink>
              <span
                v-else
                class="truncate font-medium"
                :aria-current="i === layout.crumbs.length - 1 ? 'page' : undefined"
              >
                {{ c.label }}
              </span>
            </li>
          </ol>
        </nav>
        <DemoLabel v-if="DemoLabel" />
        <LiveIndicator />
        <RouterLink
          to="/alarms"
          class="hover:bg-accent flex items-center gap-1.5 rounded-md px-2 py-1 font-mono text-[0.92rem]"
          :class="alarms.openCount ? 'text-status-down' : 'text-muted-foreground'"
          :aria-label="`${alarms.openCount} open alarms`"
          data-testid="header-alarm-count"
        >
          <Bell class="size-3.5" aria-hidden="true" />
          {{ alarms.openCount }} open
        </RouterLink>
        <ThemeToggle />
        <UserMenu v-if="session.user" />
      </header>

      <div
        v-if="heartbeatWarning"
        class="bg-status-warning/15 text-foreground border-status-warning/40 flex items-center gap-2 border-b px-4 py-1.5"
        role="alert"
        data-testid="heartbeat-warning"
      >
        <TriangleAlert
          class="size-4 shrink-0"
          style="color: var(--status-warning)"
          aria-hidden="true"
        />
        <span>
          No heartbeat destination is set, so nothing will tell you if Probeward itself stops.
          <RouterLink to="/settings/global" class="text-foreground underline underline-offset-2"
            >Set one up</RouterLink
          >
        </span>
        <AppButton
          v-if="session.can('admin')"
          size="sm"
          variant="ghost"
          class="ml-auto"
          :loading="dismissal.busy.value"
          data-testid="dismiss-heartbeat-warning"
          @click="dismissHeartbeatWarning"
          >Don't show again</AppButton
        >
      </div>
      <div
        v-if="runtimeDown"
        class="bg-status-failure/10 border-status-failure/40 flex items-center gap-2 border-b px-4 py-1.5"
        role="alert"
        data-testid="runtime-warning"
      >
        <TriangleAlert
          class="size-4 shrink-0"
          style="color: var(--status-failure)"
          aria-hidden="true"
        />
        <span>
          <span :title="system.status?.runtime.detail">The monitoring runtime is not running.</span>
          Sensors are not being polled and the instant controls are unavailable.
        </span>
      </div>
      <div
        v-if="deliveryTrouble"
        class="bg-status-down/10 border-status-down/40 flex items-center gap-2 border-b px-4 py-1.5"
        role="alert"
        data-testid="delivery-warning"
      >
        <TriangleAlert class="text-status-down size-4 shrink-0" aria-hidden="true" />
        <span>
          {{ deliveryTrouble }} notification
          {{ deliveryTrouble === 1 ? 'delivery needs' : 'deliveries need' }}
          attention.
          <RouterLink to="/alarms" class="text-foreground underline underline-offset-2"
            >See alarms</RouterLink
          >
        </span>
      </div>

      <main id="main" class="min-h-0 flex-1 overflow-auto" tabindex="-1">
        <RouterView />
      </main>
    </div>
    <DialogHost />
  </div>
</template>
