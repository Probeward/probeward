<script setup lang="ts">
import { computed } from 'vue'
import { RouterLink, RouterView, useRoute } from 'vue-router'
import { useCrumbs } from '@/stores/layout'
import { useSessionStore } from '@/stores/session'

const session = useSessionStore()
const route = useRoute()

const tabs = computed(() =>
  [
    { to: '/settings/credentials', label: 'Credentials' },
    { to: '/settings/destinations', label: 'Notifications' },
    { to: '/settings/global', label: 'Global' },
    { to: '/settings/users', label: 'Users', admin: true },
    { to: '/settings/audit', label: 'Audit log', admin: true },
    { to: '/settings/system', label: 'System' },
    { to: '/settings/probes', label: 'Probes' },
    { to: '/settings/wardens', label: 'Wardens', admin: true },
    { to: '/settings/playbooks', label: 'Playbooks', admin: true },
    { to: '/settings/schedules', label: 'Schedules' },
    { to: '/settings/files', label: 'Files', admin: true },
    { to: '/settings/sso', label: 'Single sign-on', admin: true },
  ].filter((t) => !t.admin || session.can('admin')),
)

useCrumbs(() => [{ label: 'Settings', to: '/settings' }, { label: String(route.meta.title ?? '') }])
</script>

<template>
  <div class="mx-auto flex max-w-5xl flex-col gap-4 p-6">
    <h1 class="text-[1.35rem] font-semibold">Settings</h1>
    <nav class="border-border flex gap-1 overflow-x-auto border-b" aria-label="Settings sections">
      <RouterLink
        v-for="t in tabs"
        :key="t.to"
        :to="t.to"
        class="text-muted-foreground -mb-px border-b-2 border-transparent px-3 py-1.5 font-medium whitespace-nowrap"
        active-class="!border-primary !text-foreground"
      >
        {{ t.label }}
      </RouterLink>
    </nav>
    <RouterView />
  </div>
</template>
