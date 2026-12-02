<script setup lang="ts">
import { reactive } from 'vue'
import { RouterLink } from 'vue-router'
import { ChevronDown, ChevronRight, TrendingUp } from '@lucide/vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { BREACH_LABEL, foldedLabel, usualRange } from '@/lib/anomaly'
import { ageOf, formatDateTime, formatValue } from '@/lib/format'
import { useNow } from '@/lib/useNow'
import { useAnomaliesStore } from '@/stores/anomalies'
import { useCrumbs } from '@/stores/layout'
import { onMounted } from 'vue'

useCrumbs(() => [{ label: 'Anomalies' }])

const store = useAnomaliesStore()
const now = useNow()
// Devices are folded until opened; the open ones are kept by id so a reload does not close them.
const open = reactive(new Set<string>())

onMounted(() => void store.fetch())

function toggle(id: string) {
  if (open.has(id)) open.delete(id)
  else open.add(id)
}
</script>

<template>
  <div class="mx-auto flex max-w-6xl flex-col gap-5 p-6">
    <div>
      <h1 class="text-[1.35rem] font-semibold">Anomalies</h1>
      <p class="text-muted-foreground max-w-prose">
        Channels outside the range they usually have at this time. An anomaly is a warning, shown in
        orange: it never raises an alarm or sends a notification.
      </p>
    </div>

    <section class="bg-card border-border rounded-lg border" data-testid="anomalies">
      <header class="border-border border-b px-4 py-2.5">
        <h2 class="font-label">Active ({{ store.count }})</h2>
      </header>
      <StateBlock v-if="!store.loaded && !store.error" state="loading" />
      <StateBlock
        v-else-if="store.error && !store.loaded"
        state="error"
        :message="store.error.message"
        @retry="store.fetch()"
      />
      <div
        v-else-if="store.devices.length === 0"
        class="text-muted-foreground flex flex-col items-center gap-2 px-6 py-10 text-center"
        data-testid="no-anomalies"
      >
        <TrendingUp class="size-6" aria-hidden="true" />
        <p class="text-foreground font-medium">No anomalies</p>
        <p class="max-w-prose">
          Every watched channel is within its usual range. Channels are watched when anomaly
          detection is switched on in the sensor's settings; a channel learns for 7 days first.
        </p>
      </div>
      <ul v-else class="divide-border divide-y">
        <li v-for="d in store.devices" :key="d.device_id" data-testid="anomaly-device">
          <button
            class="hover:bg-accent/60 flex w-full items-center gap-2 px-4 py-2.5 text-left"
            :aria-expanded="open.has(d.device_id)"
            data-testid="anomaly-fold"
            @click="toggle(d.device_id)"
          >
            <ChevronDown
              v-if="open.has(d.device_id)"
              class="size-3.5 shrink-0"
              aria-hidden="true"
            />
            <ChevronRight v-else class="size-3.5 shrink-0" aria-hidden="true" />
            <span class="font-medium" style="color: var(--status-anomaly)">{{
              foldedLabel(d)
            }}</span>
            <span
              v-if="d.group_path.length"
              class="text-muted-foreground min-w-0 truncate font-mono text-[0.85rem]"
              >{{ d.group_path.join(' / ') }}</span
            >
          </button>
          <ul v-if="open.has(d.device_id)" class="divide-border border-border divide-y border-t">
            <li
              v-for="a in d.anomalies"
              :key="`${a.sensor_id}:${a.channel}`"
              class="flex flex-wrap items-baseline gap-x-4 gap-y-0.5 py-2 pr-4 pl-10"
              data-testid="anomaly-line"
            >
              <RouterLink
                :to="{ name: 'sensor', params: { id: a.sensor_id } }"
                class="underline underline-offset-2"
                >{{ a.sensor_name }}</RouterLink
              >
              <span>{{ a.channel_name }}</span>
              <span class="font-mono" style="color: var(--status-anomaly)">
                {{ formatValue(a.value, a.unit) }}, {{ BREACH_LABEL[a.breach] }} the usual
                {{ usualRange(a) }}
              </span>
              <time
                :datetime="a.since"
                class="text-muted-foreground font-mono text-[0.85rem]"
                :title="formatDateTime(a.since)"
              >
                since {{ formatDateTime(a.since) }} ({{ ageOf(a.since, now) ?? '?' }} ago)
              </time>
            </li>
          </ul>
        </li>
      </ul>
    </section>
  </div>
</template>
