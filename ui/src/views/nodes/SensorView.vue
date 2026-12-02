<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { RouterLink, useRoute } from 'vue-router'
import { TabsContent, TabsList, TabsRoot, TabsTrigger } from 'reka-ui'
import { api, ApiError } from '@/api/client'
import { type AnomalySettings, type Limits, type NodeSettingsResult, type Scan } from '@/api/types'
import DerivedParamsForm from '@/components/forms/DerivedParamsForm.vue'
import ParamsForm from '@/components/forms/ParamsForm.vue'
import PushTokenCard from '@/components/forms/PushTokenCard.vue'
import DependenciesCard from '@/components/forms/DependenciesCard.vue'
import SettingsEditor from '@/components/forms/SettingsEditor.vue'
import NodeIncidents from '@/components/alarms/NodeIncidents.vue'
import SensorGraphs from '@/components/charts/SensorGraphs.vue'
import SensorEvents from '@/components/nodes/SensorEvents.vue'
import ChannelsTable from '@/components/nodes/ChannelsTable.vue'
import FailureMeans from '@/components/nodes/FailureMeans.vue'
import NodeHeader from '@/components/nodes/NodeHeader.vue'
import HandlingChips from '@/components/status/HandlingChips.vue'
import LevelBadge from '@/components/status/LevelBadge.vue'
import NodeTimeline from '@/components/timeline/NodeTimeline.vue'
import AppButton from '@/components/ui/AppButton.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSwitch from '@/components/ui/AppSwitch.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { formatChannelValue, metaOfDetail } from '@/lib/channelNames'
import { ageOf, formatDateTime, formatDuration } from '@/lib/format'
import { settingsByChannel } from '@/lib/anomaly'
import { isDerivedKind } from '@/lib/derivedParams'
import { buildParams, fieldsFromSchema, type FormValues } from '@/lib/schemaForm'
import { freshnessView, healthLevel } from '@/lib/sensorView'
import { anomalyMark, handlingOf } from '@/lib/status'
import { nodeKey, suppressors } from '@/lib/treeModel'
import { useDetail } from '@/lib/useDetail'
import { useNow } from '@/lib/useNow'
import { useSubmit } from '@/lib/useSubmit'
import { useCatalogStore } from '@/stores/catalog'
import { useCrumbs } from '@/stores/layout'
import { useConfirmStore } from '@/stores/confirm'
import { useToastStore } from '@/stores/toast'
import { useTreeStore } from '@/stores/tree'

const props = defineProps<{ id: string }>()
const route = useRoute()
const tree = useTreeStore()
const catalog = useCatalogStore()
const toast = useToastStore()
const confirm = useConfirmStore()
const now = useNow()

const { data, loading, error, reload } = useDetail(
  () => props.id,
  (id) => api.get('/api/v1/sensors/{id}', { path: { id } }),
)

const tab = ref(route.hash === '#settings' ? 'settings' : 'overview')
watch(
  () => route.hash,
  (h) => {
    if (h === '#settings') tab.value = 'settings'
  },
)

const treeNode = computed(() => {
  const n = tree.node(nodeKey('sensor', props.id))
  return n?.kind === 'sensor' ? n : undefined
})
// The tree holds the live status; the detail's own copy is the fallback before it loads.
const status = computed(() => treeNode.value?.data.status ?? data.value?.status ?? null)
const kind = computed(() =>
  data.value ? catalog.kindByName.get(data.value.sensor.kind) : undefined,
)
const deviceNode = computed(() =>
  treeNode.value?.parentKey ? tree.node(treeNode.value.parentKey) : undefined,
)

useCrumbs(() => [
  { label: 'Tree', to: '/tree' },
  ...(data.value?.path ?? []).map((p, i, all) => ({
    label: p.name,
    to: i < all.length - 1 ? `/${p.node.type}s/${p.node.id}` : undefined,
  })),
])

const canEdit = computed(() => data.value?.actions.includes('configure') ?? false)
const fresh = computed(() => freshnessView(status.value))
const handling = computed(() => handlingOf(status.value, treeNode.value?.effectivelyPaused))
const suppressedBy = computed(() =>
  status.value?.suppressed && tree.built && treeNode.value
    ? (suppressors(tree.built, treeNode.value)[0]?.name ?? null)
    : null,
)
const liveValues = computed(
  () => new Map((status.value?.last_values ?? []).map((v) => [v.key, v.value ?? null])),
)

// A script, plugin or push sensor can start reporting a channel the page has not listed. Its
// name arrives with the next fetch, a moment after the value, so ask once per new key.
const askedKeys = new Set<string>()
let namesTimer: ReturnType<typeof setTimeout> | null = null
watch(
  () => (status.value?.last_values ?? []).map((v) => v.key).join('\n'),
  () => {
    // Listed by its key alone is how a channel looks before its name has been stored.
    const named = new Set(
      (data.value?.channels ?? []).filter((c) => c.name !== c.key || c.unit).map((c) => c.key),
    )
    const fresh = (status.value?.last_values ?? []).map((v) => v.key).filter((k) => !named.has(k))
    if (fresh.length === 0 || fresh.every((k) => askedKeys.has(k))) return
    for (const k of fresh) askedKeys.add(k)
    if (namesTimer) clearTimeout(namesTimer)
    namesTimer = setTimeout(() => void reload(), 600)
  },
)
onBeforeUnmount(() => {
  if (namesTimer) clearTimeout(namesTimer)
})

const target = computed(() => ({
  kind: 'sensor' as const,
  id: props.id,
  name: data.value?.sensor.name ?? '',
  version: data.value?.sensor.version ?? 0,
  openIncidentId: status.value?.open_incident_id,
}))
const subject = computed(() => ({
  kind: 'sensor' as const,
  actions: data.value?.actions ?? [],
  sensorKind: data.value?.sensor.kind,
  paused: Boolean(treeNode.value?.effectivelyPaused),
  simulated: Boolean(status.value?.simulated),
  hasOpenIncident: Boolean(status.value?.open_incident_id),
}))

// Last scans -------------------------------------------------------------------------------------
const scans = ref<Scan[]>([])
const scansError = ref('')
async function loadScans() {
  try {
    scans.value = await api.get('/api/v1/sensors/{id}/scans/latest', {
      path: { id: props.id },
      query: { n: 20 },
    })
    scansError.value = ''
  } catch (e) {
    scansError.value = e instanceof ApiError ? e.message : 'Could not load the scans.'
  }
}
onMounted(loadScans)
watch(() => props.id, loadScans)
watch(
  () => status.value?.last_poll_at,
  () => void loadScans(),
)

const metaOf = computed(() => metaOfDetail(data.value?.channels))

function scanValues(s: Scan): string {
  return s.channels
    .map((c) => {
      const meta = metaOf.value(c.key)
      return `${meta.name} ${formatChannelValue(c.value, meta)}`
    })
    .join(' · ')
}

// Settings: name, parameters ------------------------------------------------------------------
const form = useSubmit()
const name = ref('')
const enabled = ref(true)
const values = ref<FormValues>({})
const paramErrors = ref<Record<string, string>>({})
const params = computed(() => (data.value?.sensor.params ?? {}) as Record<string, unknown>)
const fields = computed(() => fieldsFromSchema(kind.value?.params_schema))
const derived = computed(() => isDerivedKind(data.value?.sensor.kind))
const derivedForm = ref<InstanceType<typeof DerivedParamsForm> | null>(null)
const serverFieldErrors = computed(() =>
  Object.fromEntries(
    (form.error.value?.fields ?? [])
      .filter((f) => f.field.startsWith('params.'))
      .map((f) => [f.field.slice('params.'.length), f.message]),
  ),
)

watch(
  () => data.value?.sensor.version,
  () => {
    if (!data.value) return
    name.value = data.value.sensor.name
    enabled.value = data.value.sensor.enabled
  },
  { immediate: true },
)

async function saveSettings() {
  if (!data.value) return
  const built = derived.value
    ? (derivedForm.value?.build() ?? { params: {}, errors: { sources: 'Not ready.' } })
    : buildParams(fields.value, values.value)
  paramErrors.value = built.errors
  if (Object.keys(built.errors).length) return
  const r = await form.run(() =>
    api.patch(
      '/api/v1/sensors/{id}',
      {
        name: name.value.trim(),
        enabled: enabled.value,
        params: built.params,
        version: data.value?.sensor.version ?? 0,
      },
      { path: { id: props.id } },
    ),
  )
  if (r) {
    toast.success('Sensor saved.')
    await Promise.all([reload(), tree.fetch()])
  }
}

// Per-channel limit overrides --------------------------------------------------------------------
const limitsForm = useSubmit()
const channelsTable = ref<InstanceType<typeof ChannelsTable> | null>(null)

async function setLimits(key: string, limits: Limits | null) {
  if (!data.value) return
  const next = { ...data.value.sensor.channel_limits }
  if (limits === null || Object.keys(limits).length === 0) delete next[key]
  else next[key] = limits
  const r = await limitsForm.run(() =>
    api.patch(
      '/api/v1/sensors/{id}',
      { channel_limits: next, version: data.value?.sensor.version ?? 0 },
      { path: { id: props.id } },
    ),
  )
  if (r) {
    toast.success(limits ? 'Limits saved.' : 'Limits reset to the template default.')
    channelsTable.value?.stop()
    await reload()
  }
}

async function setAnomaly(key: string, settings: AnomalySettings | null) {
  if (!data.value) return
  const next = { ...data.value.sensor.channel_anomaly }
  if (settings === null) delete next[key]
  else next[key] = settings
  const r = await limitsForm.run(() =>
    api.patch(
      '/api/v1/sensors/{id}',
      { channel_anomaly: next, version: data.value?.sensor.version ?? 0 },
      { path: { id: props.id } },
    ),
  )
  if (r) {
    toast.success(settings ? 'Anomaly settings saved.' : 'Anomaly settings reset to the default.')
    channelsTable.value?.stop()
    await reload()
  }
}

// Re-baseline: forget the history the usual ranges were learnt from.
const rebaselining = ref(false)
async function rebaseline() {
  const ok = await confirm.ask({
    title: `Re-baseline ${data.value?.sensor.name ?? 'this sensor'}?`,
    message:
      'The usual ranges are learnt again from now. History before this moment is forgotten for anomaly detection, and every watched channel goes back to learning.',
    details: [
      'No anomaly is reported on a channel until it has learnt 7 days again.',
      'Do this after a planned change that makes the old pattern meaningless, for example a server moved to another port.',
      'Graphs and stored values are not touched.',
    ],
    confirmLabel: 'Re-baseline',
    destructive: true,
  })
  if (!ok) return
  rebaselining.value = true
  try {
    await api.post('/api/v1/sensors/{id}/rebaseline', undefined, { path: { id: props.id } })
    toast.success('Re-baselined. The watched channels are learning again.')
    await reload()
  } catch (e) {
    toast.fail(e)
  } finally {
    rebaselining.value = false
  }
}

/** A dependency changed: reload this page and the tree. */
function refresh() {
  void reload()
  void tree.fetch()
}

function savedSettings(r: NodeSettingsResult) {
  if (!data.value) return
  data.value = {
    ...data.value,
    sensor: { ...data.value.sensor, settings: r.settings, version: r.version },
    effective: r.effective,
  }
}

const settingsDisabled = computed(() => !canEdit.value)

// Stored poll state ------------------------------------------------------------------------------
const forgetting = ref(false)
async function forgetState() {
  const ok = await confirm.ask({
    title: `Forget the stored state of ${data.value?.sensor.name ?? 'this sensor'}?`,
    message:
      'The next poll starts afresh: rate sensors take a new counter baseline (one poll without a rate), and an SSH sensor records the host key it is shown as the trusted one.',
    details: [
      'Do this after a host key change you expected, or a counter reset that left a rate wrong.',
      'If you did not expect the host key to change, find out why first.',
    ],
    confirmLabel: 'Forget stored state',
    destructive: true,
  })
  if (!ok) return
  forgetting.value = true
  try {
    await api.delete('/api/v1/sensors/{id}/state', { path: { id: props.id } })
    toast.success('Stored state forgotten. The next poll starts afresh.')
  } catch (e) {
    toast.fail(e)
  } finally {
    forgetting.value = false
  }
}
</script>

<template>
  <div class="mx-auto flex max-w-5xl flex-col gap-4 p-6">
    <StateBlock v-if="loading" state="loading" />
    <StateBlock
      v-else-if="error && !data"
      state="error"
      :title="error.isNotFound ? 'Sensor not found' : 'Could not load the sensor'"
      :message="error.message"
      :retry="!error.isNotFound"
      @retry="reload"
    />
    <template v-else-if="data">
      <NodeHeader
        kind-label="sensor"
        :title="data.sensor.name"
        :path="data.path"
        :subject="subject"
        :target="target"
      />

      <!-- The three aspects, side by side and never merged -->
      <section
        class="bg-card border-border grid gap-px overflow-hidden rounded-lg border sm:grid-cols-3"
        data-testid="status-block"
      >
        <div class="bg-card p-4">
          <p class="font-label mb-1.5">Health</p>
          <LevelBadge
            :level="healthLevel(status)"
            :anomaly="anomalyMark(status)"
            :label="status?.health ? undefined : 'No reading'"
          />
          <p v-if="status?.message" class="text-muted-foreground mt-1 break-words">
            {{ status.message }}
          </p>
        </div>
        <div class="bg-card p-4">
          <p class="font-label mb-1.5">Freshness</p>
          <LevelBadge v-if="fresh" :level="fresh.level" :label="fresh.label" />
          <LevelBadge v-else level="up" label="Fresh" />
          <p v-if="fresh?.detail" class="text-muted-foreground mt-1 break-words">
            {{ fresh.detail }}
          </p>
          <p class="text-muted-foreground mt-1 text-[0.88rem]">
            Last poll {{ ageOf(status?.last_poll_at, now) ?? 'never'
            }}<template v-if="ageOf(status?.last_poll_at, now)"> ago</template>
            <template v-if="status?.last_good_at"
              >; last good value {{ ageOf(status.last_good_at, now) }} ago</template
            >
          </p>
          <p
            v-if="status && status.consecutive_failures > 0"
            class="text-muted-foreground text-[0.88rem]"
            data-testid="failures-in-a-row"
          >
            {{ status.consecutive_failures }} failed
            {{ status.consecutive_failures === 1 ? 'poll' : 'polls' }} in a row<template
              v-if="status.last_values.length && status.last_good_at"
              >; the values shown are the last good ones, from
              {{ ageOf(status.last_good_at, now) }} ago</template
            >
          </p>
          <p
            v-if="status && status.missed_intervals > 0"
            class="text-muted-foreground text-[0.88rem]"
          >
            {{ status.missed_intervals }} missed
            {{ status.missed_intervals === 1 ? 'interval' : 'intervals' }}
          </p>
        </div>
        <div class="bg-card p-4">
          <p class="font-label mb-1.5">Handling</p>
          <div v-if="handling.length" class="flex flex-col gap-1">
            <HandlingChips
              :flags="handling"
              :suppressed-by="suppressedBy"
              :maintenance="status?.maintenance"
              :outside-schedule="status?.outside_schedule"
            />
          </div>
          <p v-else class="text-muted-foreground">
            Nothing is being done: not acknowledged, paused or suppressed.
          </p>
          <p v-if="status?.open_incident_id" class="mt-1">
            <RouterLink
              :to="{ name: 'alarm', params: { id: status.open_incident_id } }"
              class="text-foreground underline underline-offset-2"
              >Open incident</RouterLink
            >
          </p>
        </div>
      </section>

      <TabsRoot v-model="tab" class="flex flex-col gap-4">
        <TabsList class="border-border flex gap-1 border-b" aria-label="Sensor sections">
          <TabsTrigger
            v-for="t in [
              ['overview', 'Overview'],
              ['settings', 'Settings'],
              ['activity', 'Activity'],
            ]"
            :key="t[0]"
            :value="t[0]!"
            class="data-[state=active]:border-primary data-[state=active]:text-foreground text-muted-foreground -mb-px border-b-2 border-transparent px-3 py-1.5 font-medium"
            :data-testid="`tab-${t[0]}`"
          >
            {{ t[1] }}
          </TabsTrigger>
        </TabsList>

        <TabsContent value="overview" class="flex flex-col gap-4">
          <FailureMeans
            v-if="kind"
            :failure-means="kind.failure_means"
            :description="kind.description"
          />
          <PushTokenCard
            v-if="data.sensor.kind === 'http_push'"
            :sensor-id="id"
            :can-edit="canEdit"
            :poll-stamp="status?.last_poll_at"
          />
          <SensorEvents
            v-if="data.sensor.kind === 'snmp_trap' || data.sensor.kind === 'syslog'"
            :sensor-id="id"
            :poll-stamp="status?.last_poll_at"
            :noun="data.sensor.kind === 'snmp_trap' ? 'trap' : 'message'"
          />
          <SensorEvents
            v-else-if="data.sensor.kind === 'netflow' || data.sensor.kind === 'sflow'"
            :sensor-id="id"
            :poll-stamp="status?.last_poll_at"
            noun="traffic summary"
            title="Who talked"
            empty="No traffic summary yet. Each poll that finds finished intervals keeps one here: the biggest sources, destinations, conversations and services since the poll before, for as long as the timeline is."
          />
          <ChannelsTable
            ref="channelsTable"
            :channels="data.channels"
            :values="liveValues"
            :can-edit="canEdit"
            :busy="limitsForm.busy.value"
            :error="limitsForm.error.value?.message ?? null"
            :anomaly-overrides="settingsByChannel(data.sensor.channel_anomaly)"
            :anomaly-effective="settingsByChannel(data.sensor.effective_anomaly)"
            @save="(k, l) => setLimits(k, l)"
            @reset="(k) => setLimits(k, null)"
            @save-anomaly="(k, a) => setAnomaly(k, a)"
            @reset-anomaly="(k) => setAnomaly(k, null)"
          />
          <SensorGraphs
            :sensor-id="id"
            :channels="data.channels"
            :poll-stamp="status?.last_poll_at"
            :anomaly="settingsByChannel(data.sensor.effective_anomaly)"
          />
          <section class="bg-card border-border rounded-lg border" data-testid="scans">
            <header class="border-border border-b px-4 py-2.5">
              <h2 class="font-label">Last scans</h2>
            </header>
            <p v-if="scansError" class="text-destructive px-4 py-3" role="alert">
              {{ scansError }}
            </p>
            <p v-else-if="scans.length === 0" class="text-muted-foreground px-4 py-6 text-center">
              No scans yet. They appear here as the sensor is polled.
            </p>
            <div v-else class="overflow-x-auto">
              <table class="w-full min-w-[40rem] text-left">
                <thead>
                  <tr class="text-muted-foreground border-border border-b">
                    <th class="font-label px-4 py-2 font-normal">Time</th>
                    <th class="font-label px-2 py-2 font-normal">Result</th>
                    <th class="font-label px-2 py-2 font-normal">Health</th>
                    <th class="font-label px-2 py-2 font-normal">Took</th>
                    <th class="font-label px-2 py-2 font-normal">Values</th>
                  </tr>
                </thead>
                <tbody class="divide-border divide-y">
                  <tr v-for="s in scans" :key="s.ts" data-testid="scan-row">
                    <td class="px-4 py-1.5 font-mono text-[0.88rem]">{{ formatDateTime(s.ts) }}</td>
                    <td class="px-2 py-1.5">
                      <LevelBadge v-if="s.outcome === 'ok'" level="up" label="Succeeded" />
                      <LevelBadge
                        v-else
                        level="failure"
                        :label="`Failed: ${s.outcome.replace('_', ' ')}`"
                      />
                    </td>
                    <td class="px-2 py-1.5">
                      <LevelBadge v-if="s.health" :level="s.health" />
                      <span v-else class="text-muted-foreground">none</span>
                    </td>
                    <td class="px-2 py-1.5 font-mono text-[0.88rem]">
                      {{
                        s.duration_ms >= 1000
                          ? formatDuration(s.duration_ms / 1000)
                          : `${s.duration_ms} ms`
                      }}
                    </td>
                    <td class="px-2 py-1.5 font-mono text-[0.85rem]">{{ scanValues(s) }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>
        </TabsContent>

        <TabsContent value="settings" class="flex flex-col gap-4">
          <form
            class="bg-card border-border flex flex-col gap-3 rounded-lg border p-4"
            data-testid="sensor-form"
            @submit.prevent="saveSettings"
          >
            <h2 class="font-label">This sensor</h2>
            <FormError :message="form.summary.value" />
            <FormField v-slot="{ id: fid, invalid }" label="Name" :error="form.field('name')">
              <AppInput :id="fid" v-model="name" :invalid="invalid" :disabled="settingsDisabled" />
            </FormField>
            <div class="flex items-center gap-2">
              <AppSwitch
                id="sensor-enabled"
                v-model="enabled"
                :disabled="settingsDisabled"
                aria-label="Enabled"
              />
              <label for="sensor-enabled">Enabled. A disabled sensor is not polled.</label>
            </div>
            <DerivedParamsForm
              v-if="derived"
              ref="derivedForm"
              :kind="data.sensor.kind"
              :params="params"
              :self-id="id"
              :server-errors="serverFieldErrors"
              :disabled="settingsDisabled"
            />
            <ParamsForm
              v-else-if="kind"
              v-model="values"
              :schema="kind.params_schema"
              :params="params"
              :errors="{
                ...Object.fromEntries(fields.map((f) => [f.key, form.field(`params.${f.key}`)])),
                ...paramErrors,
              }"
              :credential-kinds="kind.credential?.kinds"
            />
            <div v-if="canEdit">
              <AppButton type="submit" variant="primary" :loading="form.busy.value"
                >Save sensor</AppButton
              >
            </div>
          </form>
          <SettingsEditor
            :id="id"
            kind="sensor"
            :name="data.sensor.name"
            :version="data.sensor.version"
            :settings="data.sensor.settings"
            :effective="data.effective"
            @saved="savedSettings"
            @changed="tree.fetch()"
          />
          <DependenciesCard
            :dependent="{ type: 'sensor', id }"
            :dependencies="data.dependencies"
            :device-id="data.sensor.device_id"
            @changed="refresh"
          />
          <section
            class="bg-card border-border flex flex-col gap-2 rounded-lg border p-4"
            data-testid="stored-state"
          >
            <h2 class="font-label">Stored state</h2>
            <p class="text-muted-foreground max-w-prose">
              Between polls the sensor keeps counter baselines (for rates) and, for SSH, the host
              key seen on first contact. If the host key changed on purpose, the sensor fails with
              "SSH host key changed" until you forget it here.
            </p>
            <div v-if="canEdit">
              <AppButton :loading="forgetting" data-testid="forget-state" @click="forgetState"
                >Forget stored state / host key</AppButton
              >
            </div>
            <p v-else class="text-muted-foreground text-[0.88rem]">
              Operators and administrators can forget it.
            </p>
          </section>
          <section
            class="bg-card border-border flex flex-col gap-2 rounded-lg border p-4"
            data-testid="rebaseline"
          >
            <h2 class="font-label">Anomaly detection</h2>
            <p class="text-muted-foreground max-w-prose">
              Usual ranges are learnt from this sensor's own history. Set the direction and
              sensitivity per channel in the channels table on the Overview tab. After a planned
              change that makes the old pattern meaningless, re-baseline to forget the history and
              learn again.
            </p>
            <div v-if="canEdit">
              <AppButton :loading="rebaselining" data-testid="rebaseline-button" @click="rebaseline"
                >Re-baseline</AppButton
              >
            </div>
            <p
              v-if="data.sensor.anomaly_rebaseline_at"
              class="text-muted-foreground text-[0.88rem]"
            >
              Last re-baselined {{ formatDateTime(data.sensor.anomaly_rebaseline_at) }}.
            </p>
            <p v-if="!canEdit" class="text-muted-foreground text-[0.88rem]">
              Operators and administrators can re-baseline.
            </p>
          </section>
          <p v-if="deviceNode" class="text-muted-foreground">
            Part of device
            <RouterLink
              :to="{ name: 'device', params: { id: deviceNode.id } }"
              class="text-foreground underline underline-offset-2"
              >{{ deviceNode.name }}</RouterLink>.
          </p>
        </TabsContent>

        <TabsContent value="activity" class="flex flex-col gap-4">
          <NodeIncidents node-type="sensor" :node-id="id" />
          <NodeTimeline node-type="sensor" :node-id="id" />
        </TabsContent>
      </TabsRoot>
    </template>
  </div>
</template>
