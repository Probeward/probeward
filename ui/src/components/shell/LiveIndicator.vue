<script setup lang="ts">
import { computed } from 'vue'
import { Radio, WifiOff } from '@lucide/vue'
import { useLiveStore } from '@/stores/live'

const live = useLiveStore()
const view = computed(() => {
  switch (live.state.conn) {
    case 'live':
      return { label: 'Live', tone: 'var(--status-up)', ok: true }
    case 'reconnecting':
      return { label: 'Reconnecting', tone: 'var(--status-warning)', ok: false }
    case 'connecting':
      return { label: 'Connecting', tone: 'var(--status-unknown)', ok: false }
    default:
      return { label: 'Offline', tone: 'var(--status-unknown)', ok: false }
  }
})
</script>

<template>
  <span
    class="inline-flex items-center gap-1.5 font-mono text-[0.9rem]"
    role="status"
    data-testid="live-indicator"
    :data-state="live.state.conn"
    :style="{ color: view.tone }"
    :title="
      view.ok
        ? 'Receiving live updates'
        : 'Live updates are not connected; the view refreshes when they return'
    "
  >
    <Radio v-if="view.ok" class="size-3.5" aria-hidden="true" />
    <WifiOff v-else class="size-3.5" aria-hidden="true" />
    {{ view.label }}
  </span>
</template>
