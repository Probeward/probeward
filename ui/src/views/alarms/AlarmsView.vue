<script setup lang="ts">
import { onMounted, watch } from 'vue'
import { RouterLink } from 'vue-router'
import { BellOff } from '@lucide/vue'
import { api } from '@/api/client'
import IncidentTable from '@/components/alarms/IncidentTable.vue'
import DeliveryList from '@/components/alarms/DeliveryList.vue'
import AppButton from '@/components/ui/AppButton.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { usePaged } from '@/lib/usePaged'
import { useAlarmsStore } from '@/stores/alarms'
import { useCrumbs } from '@/stores/layout'
import { useTreeStore } from '@/stores/tree'

useCrumbs(() => [{ label: 'Alarms' }])

const alarms = useAlarmsStore()
const tree = useTreeStore()

const closed = usePaged((cursor) =>
  api.get('/api/v1/incidents', { query: { state: 'closed', limit: 20, cursor } }),
)
onMounted(() => {
  void alarms.fetchOpen()
  void alarms.fetchAttention()
  void closed.load()
})
watch(() => alarms.changeTick, closed.load)
</script>

<template>
  <div class="mx-auto flex max-w-6xl flex-col gap-5 p-6">
    <h1 class="text-[1.35rem] font-semibold">Alarms</h1>

    <section
      v-if="alarms.attention.length"
      class="border-status-down/40 bg-status-down/10 rounded-lg border"
      aria-label="Deliveries needing attention"
      data-testid="attention"
    >
      <header class="border-status-down/30 border-b px-4 py-2.5">
        <h2 class="font-semibold">Notifications that need attention</h2>
        <p class="text-muted-foreground">
          These are failures to tell someone, not sensor failures. Check the destination in
          <RouterLink
            to="/settings/destinations"
            class="text-foreground underline underline-offset-2"
            >Settings</RouterLink
          >.
        </p>
      </header>
      <DeliveryList :deliveries="alarms.attention" />
    </section>

    <section class="bg-card border-border rounded-lg border" data-testid="open-incidents">
      <header class="border-border flex items-center justify-between border-b px-4 py-2.5">
        <h2 class="font-label">Open ({{ alarms.openCount }})</h2>
      </header>
      <StateBlock v-if="!alarms.loaded && !alarms.error" state="loading" />
      <StateBlock
        v-else-if="alarms.error && !alarms.loaded"
        state="error"
        :message="alarms.error.message"
        @retry="alarms.fetchOpen()"
      />
      <div
        v-else-if="alarms.open.length === 0"
        class="text-muted-foreground flex flex-col items-center gap-2 px-6 py-10 text-center"
        data-testid="no-alarms"
      >
        <BellOff class="size-6" aria-hidden="true" />
        <p class="text-foreground font-medium">No open alarms</p>
        <template v-if="tree.isEmpty">
          <p>
            Nothing is monitored yet, so nothing can alarm. Start with Discovery, then send a test
            notification.
          </p>
          <RouterLink to="/discovery" class="text-foreground underline underline-offset-2"
            >Start a discovery</RouterLink
          >
        </template>
        <template v-else>
          <p>
            Everything being polled is healthy. To check that a page would reach you, send a test
            from a notification destination.
          </p>
          <RouterLink
            to="/settings/destinations"
            class="text-foreground underline underline-offset-2"
            >Notification destinations</RouterLink
          >
        </template>
      </div>
      <IncidentTable v-else :incidents="alarms.open" />
    </section>

    <section class="bg-card border-border rounded-lg border" data-testid="closed-incidents">
      <header class="border-border border-b px-4 py-2.5">
        <h2 class="font-label">Recently closed</h2>
      </header>
      <StateBlock v-if="closed.loading.value" state="loading" />
      <StateBlock
        v-else-if="closed.error.value && !closed.items.value.length"
        state="error"
        :message="closed.error.value.message"
        @retry="closed.load"
      />
      <p
        v-else-if="closed.items.value.length === 0"
        class="text-muted-foreground px-4 py-6 text-center"
      >
        Nothing has closed yet.
      </p>
      <template v-else>
        <IncidentTable :incidents="closed.items.value" closed />
        <div v-if="closed.cursor.value" class="border-border border-t p-2 text-center">
          <AppButton
            size="sm"
            variant="ghost"
            :loading="closed.loadingMore.value"
            @click="closed.more"
            >Load older</AppButton
          >
        </div>
      </template>
    </section>
  </div>
</template>
