<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import { CircleAlert, CircleCheck } from '@lucide/vue'
import { api, ApiError } from '@/api/client'
import type { AppliedAddress, DiscoveryJobDetail, DiscoveryResult } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import {
  checkLabel,
  checksOf,
  identityOf,
  isActive,
  openPorts,
  previewFor,
  reachabilityOnly,
} from '@/lib/discovery'
import { formatDateTime } from '@/lib/format'
import { useSubmit } from '@/lib/useSubmit'
import { useCrumbs } from '@/stores/layout'
import { useLiveStore } from '@/stores/live'
import { useToastStore } from '@/stores/toast'
import { useTreeStore } from '@/stores/tree'

const props = defineProps<{ id: string }>()
useCrumbs(() => [{ label: 'Discovery', to: '/discovery' }, { label: 'Results' }])

const live = useLiveStore()
const tree = useTreeStore()
const toast = useToastStore()
const apply = useSubmit()

const detail = ref<DiscoveryJobDetail | null>(null)
const error = ref<ApiError | null>(null)
const loading = ref(true)
const showSilent = ref(false)
const selected = ref<Set<string>>(new Set())
const open = ref<Set<string>>(new Set())
/** `address|discovery_key` of the listed-but-unselected sensors you ticked to be added too. */
const included = ref<Set<string>>(new Set())
const applied = ref<AppliedAddress[] | null>(null)

async function load() {
  try {
    detail.value = await api.get('/api/v1/discovery/jobs/{id}', {
      path: { id: props.id },
      query: { responded_only: !showSilent.value },
    })
    error.value = null
  } catch (e) {
    error.value = e instanceof ApiError ? e : null
  } finally {
    loading.value = false
  }
}

let poll: ReturnType<typeof setInterval> | null = null
let unsubscribe: (() => void) | null = null
onMounted(() => {
  void load()
  unsubscribe = live.subscribe((m) => {
    if (m.type === 'discovery_progress' && m.job_id === props.id) void load()
    if (m.type === 'resync' || m.type === 'reconnected') void load()
  })
  // The live event is the main path; polling covers a stream that is down.
  poll = setInterval(() => {
    if (detail.value && isActive(detail.value.job.status)) void load()
  }, 4000)
})
onBeforeUnmount(() => {
  unsubscribe?.()
  if (poll) clearInterval(poll)
})
watch(showSilent, load)

const job = computed(() => detail.value?.job)
const active = computed(() => (job.value ? isActive(job.value.status) : false))
const pct = computed(() =>
  job.value && job.value.addresses_total > 0
    ? Math.round((job.value.addresses_scanned / job.value.addresses_total) * 100)
    : 0,
)
// Applying, selecting and cancelling need `configure` on the job's target.
const canApply = computed(() => {
  const j = job.value
  if (!j) return false
  return j.target_group_id
    ? tree.may('group', j.target_group_id, 'configure')
    : tree.may('probe', j.probe_id, 'configure')
})

const rows = computed(() =>
  (detail.value?.results ?? []).map((r) => ({
    r,
    preview: previewFor(r, tree.built),
    checks: checksOf(r.fingerprint),
    identity: identityOf(r.fingerprint),
    ports: openPorts(r.fingerprint),
    reach: reachabilityOnly(r),
  })),
)
const selectable = computed(() =>
  rows.value.filter(
    (x) =>
      x.r.proposal &&
      !x.r.applied_at &&
      (x.preview?.additions?.length || x.preview?.state === 'new'),
  ),
)

function toggle(addr: string, on: boolean) {
  const next = new Set(selected.value)
  if (on) next.add(addr)
  else next.delete(addr)
  selected.value = next
}
function selectAll() {
  selected.value = new Set(selectable.value.map((x) => x.r.address))
}
function toggleIncluded(addr: string, key: string, on: boolean) {
  const next = new Set(included.value)
  if (on) next.add(`${addr}|${key}`)
  else next.delete(`${addr}|${key}`)
  included.value = next
}
function toggleOpen(addr: string) {
  const next = new Set(open.value)
  if (next.has(addr)) next.delete(addr)
  else next.add(addr)
  open.value = next
}

async function cancel() {
  try {
    await api.post('/api/v1/discovery/jobs/{id}/cancel', undefined, { path: { id: props.id } })
    await load()
  } catch (e) {
    toast.fail(e)
  }
}

async function applySelected() {
  const addresses = [...selected.value]
  const include = [
    ...new Set(
      [...included.value]
        .filter((k) => selected.value.has(k.slice(0, k.indexOf('|'))))
        .map((k) => k.slice(k.indexOf('|') + 1)),
    ),
  ]
  const r = await apply.run(() =>
    api.post(
      '/api/v1/discovery/jobs/{id}/apply',
      { addresses, include },
      { path: { id: props.id } },
    ),
  )
  if (r) {
    applied.value = r.applied
    selected.value = new Set()
    included.value = new Set()
    toast.success(
      `Applied ${r.applied.length} ${r.applied.length === 1 ? 'address' : 'addresses'}.`,
    )
    await Promise.all([load(), tree.fetch()])
  }
}

const STATUS_LABEL: Record<string, string> = {
  queued: 'Queued',
  running: 'Running',
  finished: 'Finished',
  failed: 'Failed',
  cancelled: 'Cancelled',
}

function summary(r: DiscoveryResult): string {
  const p = r.proposal
  if (!p) return 'Nothing proposed'
  const n = p.sensors?.length ?? 0
  return `${p.device.name}: ${n} ${n === 1 ? 'sensor' : 'sensors'}`
}
</script>

<template>
  <div class="mx-auto flex max-w-5xl flex-col gap-4 p-6">
    <StateBlock v-if="loading" state="loading" />
    <StateBlock
      v-else-if="error && !detail"
      state="error"
      :title="error.isNotFound ? 'Discovery not found' : 'Could not load the discovery'"
      :message="error.message"
      :retry="!error.isNotFound"
      @retry="load"
    />
    <template v-else-if="detail && job">
      <header>
        <p class="font-label">discovery</p>
        <h1 class="font-mono text-[1.25rem] font-semibold">{{ job.ranges.join(', ') }}</h1>
        <p class="text-muted-foreground">Started {{ formatDateTime(job.created_at) }}</p>
      </header>

      <section
        class="bg-card border-border rounded-lg border p-4"
        data-testid="job-progress"
        :data-status="job.status"
      >
        <div class="flex items-center justify-between gap-3">
          <p>
            <strong :class="job.status === 'failed' ? 'text-destructive' : ''">{{
              STATUS_LABEL[job.status] ?? job.status
            }}</strong>
            <span class="text-muted-foreground font-mono">
              &nbsp;{{ job.addresses_scanned }} of {{ job.addresses_total }} scanned,
              {{ job.addresses_responded }} responded
            </span>
          </p>
          <AppButton v-if="active && canApply" size="sm" @click="cancel">Cancel</AppButton>
        </div>
        <div
          class="bg-muted mt-2 h-1.5 overflow-hidden rounded-full"
          role="progressbar"
          :aria-valuenow="pct"
          aria-valuemin="0"
          aria-valuemax="100"
          aria-label="Addresses scanned"
        >
          <div class="bg-primary h-full transition-[width]" :style="{ width: `${pct}%` }" />
        </div>
        <p v-if="job.status === 'queued'" class="text-muted-foreground mt-2">
          Waiting to start. If this stays queued, the monitoring runtime is not running and nothing
          will be scanned.
        </p>
        <p v-if="job.error" class="text-destructive mt-2" role="alert">{{ job.error }}</p>
      </section>

      <section
        v-if="applied"
        class="border-success/40 bg-success/10 rounded-lg border p-4"
        data-testid="applied"
      >
        <h2 class="font-semibold">Applied</h2>
        <ul class="mt-1">
          <li v-for="a in applied" :key="a.address">
            <span class="font-mono">{{ a.address }}</span>:
            {{ a.device_created ? 'new device' : 'existing device' }}, {{ a.sensors_created }}
            {{ a.sensors_created === 1 ? 'sensor' : 'sensors' }} added<template
              v-if="a.sensors_existing"
              >, {{ a.sensors_existing }} already there</template
            ><template v-if="a.notify_rule_set"
              >; incidents now go to the destination chosen for this discovery</template
            ><template v-if="a.skipped.length">; skipped: {{ a.skipped.join('; ') }}</template>
          </li>
        </ul>
        <p class="mt-2">
          Next, check that a page would reach you:
          <RouterLink
            to="/settings/destinations"
            class="text-foreground underline underline-offset-2"
            data-testid="next-test"
            >send a test notification</RouterLink
          >, or
          <RouterLink to="/tree" class="text-foreground underline underline-offset-2"
            >look at the tree</RouterLink
          >.
        </p>
      </section>

      <section class="bg-card border-border rounded-lg border" data-testid="results">
        <header
          class="border-border flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5"
        >
          <h2 class="font-label">Results ({{ rows.length }})</h2>
          <div class="flex items-center gap-3">
            <label class="flex items-center gap-1.5 text-[0.9rem]">
              <input v-model="showSilent" type="checkbox" class="accent-[var(--primary)]" /> Show
              addresses that did not respond
            </label>
            <AppButton v-if="canApply && selectable.length" size="sm" @click="selectAll"
              >Select all new</AppButton
            >
            <AppButton
              v-if="canApply"
              size="sm"
              variant="primary"
              :disabled="selected.size === 0"
              :loading="apply.busy.value"
              data-testid="apply"
              @click="applySelected"
            >
              Apply {{ selected.size || '' }} selected
            </AppButton>
          </div>
        </header>
        <p v-if="apply.error.value" class="text-destructive px-4 py-2" role="alert">
          {{ apply.error.value.message }}
        </p>
        <p v-if="rows.length === 0" class="text-muted-foreground px-4 py-8 text-center">
          <template v-if="active"
            >Nothing has answered yet. Results appear here as addresses are scanned.</template
          >
          <template v-else
            >Nothing answered in this range. Check the range, and that the probe can reach
            it.</template
          >
        </p>
        <ul v-else class="divide-border divide-y">
          <li v-for="x in rows" :key="x.r.address" class="px-4 py-3" data-testid="result-row">
            <div class="flex flex-wrap items-center gap-x-3 gap-y-1">
              <input
                v-if="canApply && x.r.proposal"
                type="checkbox"
                class="accent-[var(--primary)]"
                :aria-label="`Select ${x.r.address}`"
                :checked="selected.has(x.r.address)"
                :disabled="Boolean(x.r.applied_at)"
                @change="toggle(x.r.address, ($event.target as HTMLInputElement).checked)"
              />
              <span class="font-mono font-medium">{{ x.r.address }}</span>
              <span
                v-if="x.r.proposal?.device.protocol"
                class="border-border text-muted-foreground rounded border px-1 font-mono text-[0.78rem] uppercase"
                data-testid="protocol-badge"
                >{{ x.r.proposal.device.protocol }}</span
              >
              <span
                v-if="x.reach"
                class="text-muted-foreground text-[0.88rem]"
                data-testid="reachability-only"
                >reachability only</span
              >
              <span v-if="!x.r.responded" class="text-muted-foreground">did not respond</span>
              <span
                v-if="x.r.applied_at"
                class="inline-flex items-center gap-1"
                style="color: var(--status-up)"
                ><CircleCheck class="size-3.5" aria-hidden="true" /> applied</span
              >
              <span class="text-muted-foreground flex-1 text-[0.9rem]">{{ summary(x.r) }}</span>
              <span
                v-if="x.r.proposal?.device.template_id"
                class="text-muted-foreground font-mono text-[0.8rem]"
                >template {{ x.r.proposal.device.template_id }}</span
              >
              <AppButton
                size="sm"
                variant="ghost"
                :aria-expanded="open.has(x.r.address)"
                @click="toggleOpen(x.r.address)"
              >
                {{ open.has(x.r.address) ? 'Hide details' : 'Details' }}
              </AppButton>
            </div>
            <p
              v-if="x.identity.length"
              class="text-muted-foreground mt-0.5 truncate text-[0.88rem]"
            >
              {{ x.identity.join(' · ') }}
            </p>

            <!-- Rediscovery preview: additions and what stays -->
            <div v-if="x.preview" class="mt-1 text-[0.9rem]" data-testid="preview">
              <template v-if="x.preview.state === 'existing'">
                Already monitored as
                <RouterLink
                  v-if="x.preview.deviceId"
                  :to="{ name: 'device', params: { id: x.preview.deviceId } }"
                  class="underline"
                  >{{ x.preview.deviceName }}</RouterLink>.
                <template v-if="x.preview.additions?.length"
                  >Applying adds {{ x.preview.additions.map((s) => s.name).join(', ') }}. Existing
                  sensors, overrides and history are kept.</template
                >
                <template v-else>Nothing new to add.</template>
              </template>
              <template v-else
                >New device. Applying adds:
                {{ x.preview.additions?.map((s) => s.name).join(', ') || 'no sensors' }}.</template
              >
            </div>

            <div v-if="open.has(x.r.address)" class="bg-muted/40 mt-2 rounded-md p-3">
              <p class="font-label mb-1.5">Checks</p>
              <ul v-if="x.checks.length" class="flex flex-col gap-1">
                <li v-for="c in x.checks" :key="c.check" class="flex items-start gap-2">
                  <component
                    :is="c.ok ? CircleCheck : CircleAlert"
                    class="mt-0.5 size-3.5 shrink-0"
                    :style="{ color: c.ok ? 'var(--status-up)' : 'var(--status-failure)' }"
                    aria-hidden="true"
                  />
                  <span
                    ><strong>{{ checkLabel(c.check) }}</strong
                    >: {{ c.ok ? 'worked' : 'failed'
                    }}<span class="text-muted-foreground"> - {{ c.detail }}</span></span
                  >
                </li>
              </ul>
              <p v-else class="text-muted-foreground">
                The scan recorded no per-check detail. Open ports:
                {{ x.ports.length ? x.ports.join(', ') : 'none seen' }}.
              </p>
              <template v-if="x.r.proposal?.sensors?.length">
                <p class="font-label mt-3 mb-1.5">Proposed sensors</p>
                <ul class="grid gap-x-4 sm:grid-cols-2">
                  <li v-for="s in x.r.proposal.sensors" :key="s.discovery_key">
                    <label
                      v-if="
                        s.selected === false &&
                        canApply &&
                        !x.r.applied_at &&
                        x.preview?.optional?.some((o) => o.discovery_key === s.discovery_key)
                      "
                      class="inline-flex items-center gap-1.5"
                      data-testid="optional-sensor"
                    >
                      <input
                        type="checkbox"
                        class="accent-[var(--primary)]"
                        :aria-label="`Also add ${s.name}`"
                        :checked="included.has(`${x.r.address}|${s.discovery_key}`)"
                        @change="
                          toggleIncluded(
                            x.r.address,
                            s.discovery_key,
                            ($event.target as HTMLInputElement).checked,
                          )
                        "
                      />
                    </label>
                    {{ s.name }}
                    <span
                      v-if="s.selected === false"
                      class="text-muted-foreground text-[0.82rem]"
                      data-testid="not-selected"
                      >(not selected: parked or a template)</span
                    >
                    <span class="text-muted-foreground font-mono text-[0.78rem]">{{ s.kind }}</span>
                    <span
                      v-if="x.preview?.unchanged?.some((u) => u.discovery_key === s.discovery_key)"
                      class="text-muted-foreground text-[0.82rem]"
                    >
                      (already there)</span
                    >
                  </li>
                </ul>
              </template>
            </div>
          </li>
        </ul>
      </section>
    </template>
  </div>
</template>
