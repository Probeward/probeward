<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import { FlaskConical } from '@lucide/vue'
import { api } from '@/api/client'
import DeliveryList from '@/components/alarms/DeliveryList.vue'
import MaintenanceSessions from '@/components/alarms/MaintenanceSessions.vue'
import NodeTimeline from '@/components/timeline/NodeTimeline.vue'
import LevelBadge from '@/components/status/LevelBadge.vue'
import AppButton from '@/components/ui/AppButton.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { ageOf, formatDateTime, formatDuration } from '@/lib/format'
import type { ChannelDetail } from '@/api/types'
import { metaOfDetail } from '@/lib/channelNames'
import { readFacts } from '@/lib/incidentFacts'
import type { Level } from '@/lib/status'
import { useDetail } from '@/lib/useDetail'
import { useNow } from '@/lib/useNow'
import { useAlarmsStore } from '@/stores/alarms'
import { useDialogsStore } from '@/stores/dialogs'
import { useCrumbs } from '@/stores/layout'
import { useTreeStore } from '@/stores/tree'

const props = defineProps<{ id: string }>()
const alarms = useAlarmsStore()
const dialogs = useDialogsStore()
const tree = useTreeStore()
const now = useNow()

const { data, loading, error, reload } = useDetail(
  () => props.id,
  (id) => api.get('/api/v1/incidents/{id}', { path: { id } }),
)
watch(() => alarms.changeTick, reload)

useCrumbs(() => [
  { label: 'Alarms', to: '/alarms' },
  { label: data.value?.incident.summary ?? 'Incident' },
])

const inc = computed(() => data.value?.incident)
// The incident stores keys; the sensor's channels say what they are called and measured in.
const channels = ref<ChannelDetail[] | undefined>(undefined)
watch(
  () => inc.value?.sensor_id,
  async (sensor) => {
    channels.value = undefined
    if (!sensor) return
    try {
      channels.value = (await api.get('/api/v1/sensors/{id}', { path: { id: sensor } })).channels
    } catch {
      // The sensor is gone or unreadable: the keys are shown as they are.
    }
  },
  { immediate: true },
)
const facts = computed(() =>
  readFacts(inc.value?.facts, channels.value ? metaOfDetail(channels.value) : undefined),
)
const open = computed(() => inc.value !== undefined && !inc.value.closed_at)
const level = computed<Level>(() => {
  switch (inc.value?.severity) {
    case 'warning':
      return 'warning'
    case 'collection_failure':
      return 'failure'
    case 'probe_lost':
      return 'unknown'
    default:
      return 'down'
  }
})
const LABEL: Record<string, string> = {
  down: 'Down',
  warning: 'Warning',
  collection_failure: 'Collection failure',
  probe_lost: 'Probe lost',
}
const delivered = computed(
  () => data.value?.deliveries.filter((d) => d.status === 'delivered').length ?? 0,
)
const retrying = computed(
  () =>
    data.value?.deliveries.filter((d) => d.status === 'retrying' || d.status === 'pending')
      .length ?? 0,
)
const gaveUp = computed(
  () => data.value?.deliveries.filter((d) => d.status === 'exhausted').length ?? 0,
)
const hasFacts = computed(
  () =>
    facts.value.trigger.length ||
    facts.value.lastGood ||
    facts.value.dependencyPath.length ||
    facts.value.suppressed.length,
)

function ack() {
  if (inc.value)
    dialogs.open({ type: 'acknowledge', incidentId: inc.value.id, label: inc.value.summary })
}
</script>

<template>
  <div class="mx-auto flex max-w-4xl flex-col gap-4 p-6">
    <StateBlock v-if="loading" state="loading" />
    <StateBlock
      v-else-if="error && !data"
      state="error"
      :title="error.isNotFound ? 'Incident not found' : 'Could not load the incident'"
      :message="error.message"
      :retry="!error.isNotFound"
      @retry="reload"
    />
    <template v-else-if="data && inc">
      <header class="flex flex-wrap items-start justify-between gap-3">
        <div class="min-w-0">
          <p class="font-label">incident {{ open ? '(open)' : '(closed)' }}</p>
          <h1 class="text-[1.35rem] leading-tight font-semibold" data-testid="incident-title">
            {{ inc.summary }}
          </h1>
          <p class="text-muted-foreground mt-1 flex flex-wrap items-center gap-2">
            <LevelBadge :level="level" :label="LABEL[inc.severity] ?? inc.severity" />
            <span
              v-if="inc.simulated"
              class="inline-flex items-center gap-1 rounded border px-1 font-mono text-[0.78rem]"
              :style="{ color: 'var(--status-simulated)', borderColor: 'var(--status-simulated)' }"
            >
              <FlaskConical class="size-3" aria-hidden="true" /> SIMULATED
            </span>
            <template v-if="inc.device_id">
              <RouterLink
                :to="{ name: 'device', params: { id: inc.device_id } }"
                class="underline"
                >{{ data.device_name ?? 'device' }}</RouterLink
              >
            </template>
            <template v-if="inc.sensor_id">
              /
              <RouterLink
                :to="{ name: 'sensor', params: { id: inc.sensor_id } }"
                class="underline"
                >{{ data.sensor_name ?? 'sensor' }}</RouterLink
              >
            </template>
          </p>
        </div>
        <AppButton
          v-if="open && !inc.acknowledged_at && tree.mayOnSubject(inc, 'control')"
          variant="primary"
          @click="ack"
          >Acknowledge</AppButton
        >
      </header>

      <dl
        class="bg-card border-border grid gap-px overflow-hidden rounded-lg border sm:grid-cols-3"
      >
        <div class="bg-card p-4">
          <dt class="font-label mb-1">Opened</dt>
          <dd>
            {{ formatDateTime(inc.opened_at)
            }}<span class="text-muted-foreground block text-[0.88rem]"
              >{{ ageOf(inc.opened_at, now) }} ago</span
            >
          </dd>
        </div>
        <div class="bg-card p-4">
          <dt class="font-label mb-1">{{ inc.closed_at ? 'Closed' : 'Acknowledged' }}</dt>
          <dd v-if="inc.closed_at">
            {{ formatDateTime(inc.closed_at) }}
            <span class="text-muted-foreground block text-[0.88rem]">
              lasted
              {{ formatDuration((Date.parse(inc.closed_at) - Date.parse(inc.opened_at)) / 1000) }}
            </span>
          </dd>
          <dd v-else-if="inc.acknowledged_at">
            by
            <span data-testid="acked-by">{{ inc.acknowledged_by_name ?? 'a deleted user' }}</span>
            <span class="text-muted-foreground block text-[0.88rem]">
              {{ ageOf(inc.acknowledged_at, now) }} ago<template v-if="inc.ack_note"
                >: {{ inc.ack_note }}</template
              >
            </span>
          </dd>
          <dd v-else class="text-muted-foreground">
            Not yet. Repeat notifications continue until someone does.
          </dd>
          <dd
            v-if="inc.closed_at && inc.acknowledged_at"
            class="text-muted-foreground text-[0.88rem]"
          >
            Acknowledged by {{ inc.acknowledged_by_name ?? 'a deleted user'
            }}<template v-if="inc.ack_note">: {{ inc.ack_note }}</template>
          </dd>
        </div>
        <div class="bg-card p-4">
          <dt class="font-label mb-1">Notifications</dt>
          <dd>
            {{ data.deliveries.length }} {{ data.deliveries.length === 1 ? 'message' : 'messages'
            }}<span class="text-muted-foreground block text-[0.88rem]"
              >{{ delivered }} delivered<template v-if="retrying"
                >, {{ retrying }} retrying</template
              ><template v-if="gaveUp">, {{ gaveUp }} gave up</template></span
            >
          </dd>
        </div>
      </dl>

      <section class="bg-card border-border rounded-lg border" data-testid="deliveries-section">
        <header class="border-border border-b px-4 py-2.5">
          <h2 class="font-label">Deliveries</h2>
          <p class="text-muted-foreground text-[0.88rem]">
            Whether each destination was told. This is separate from the sensor's health.
          </p>
        </header>
        <p v-if="data.deliveries.length === 0" class="text-muted-foreground px-4 py-6 text-center">
          No notification was sent for this incident. The sensor may have no notification rule, or
          the incident is a warning that no rule opts in to.
        </p>
        <DeliveryList v-else :deliveries="data.deliveries" />
      </section>

      <section
        v-if="hasFacts"
        class="bg-card border-border rounded-lg border p-4"
        data-testid="facts"
      >
        <h2 class="font-label mb-2">What triggered it</h2>
        <dl v-if="facts.trigger.length" class="grid grid-cols-[10rem_1fr] gap-y-1">
          <template v-for="t in facts.trigger" :key="t.label">
            <dt class="text-muted-foreground">{{ t.label }}</dt>
            <dd class="font-mono">{{ t.value }}</dd>
          </template>
        </dl>
        <template v-if="facts.lastGood">
          <h3 class="font-label mt-4 mb-1.5">Last good sample</h3>
          <p v-if="facts.lastGood.values.length === 0" class="text-muted-foreground">
            There was no good sample before this.
          </p>
          <ul v-else class="font-mono">
            <li v-for="v in facts.lastGood.values" :key="v.name">{{ v.name }}: {{ v.text }}</li>
          </ul>
          <p v-if="facts.lastGood.ageSecs !== null" class="text-muted-foreground text-[0.88rem]">
            {{ formatDuration(facts.lastGood.ageSecs) }} old when the incident opened
          </p>
        </template>
        <template v-if="facts.dependencyPath.length">
          <h3 class="font-label mt-4 mb-1.5">Dependency path</h3>
          <ol class="list-decimal pl-5">
            <li v-for="(d, i) in facts.dependencyPath" :key="i">
              {{ d.device }} / {{ d.sensor
              }}<span v-if="d.detail" class="text-muted-foreground"> ({{ d.detail }})</span>
            </li>
          </ol>
        </template>
        <template v-if="facts.suppressed.length">
          <h3 class="font-label mt-4 mb-1.5">Checks suppressed under this incident</h3>
          <ul class="list-disc pl-5">
            <li v-for="(d, i) in facts.suppressed" :key="i">
              {{ d.device }} / {{ d.sensor
              }}<span v-if="d.detail" class="text-muted-foreground">: {{ d.detail }}</span>
            </li>
          </ul>
        </template>
      </section>

      <MaintenanceSessions :incident-id="inc.id" />

      <NodeTimeline :incident-id="inc.id" title="Incident timeline" />
    </template>
  </div>
</template>
