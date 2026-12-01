<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import type { ApiError } from '@/api/client'
import type { TopologyAcceptOutcome, TopologyProposal } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { formatDateTime } from '@/lib/format'
import {
  CONFIDENCE_LABEL,
  CURRENT_LABEL,
  PROTOCOL_LABEL,
  devicesInScope,
  evidenceText,
  hasParent,
  scopeOptions,
  whyNotAcceptable,
} from '@/lib/topology'
import { useSubmit } from '@/lib/useSubmit'
import { useCrumbs } from '@/stores/layout'
import { useToastStore } from '@/stores/toast'
import { useTopologyStore } from '@/stores/topology'
import { useTreeStore } from '@/stores/tree'

useCrumbs(() => [{ label: 'Topology' }])

const tree = useTreeStore()
const topology = useTopologyStore()
const toast = useToastStore()
const form = useSubmit()
const accepting = useSubmit()

const scopes = computed(() => scopeOptions(tree.roots))
const scopeValue = ref('')
const rootId = ref('')
const selected = ref<Set<string>>(new Set())
const outcomes = ref<TopologyAcceptOutcome[] | null>(null)
const scope = computed(() => scopes.value.find((s) => s.value === scopeValue.value) ?? null)
const canRun = computed(() =>
  scope.value ? tree.may('probe', scope.value.probeId, 'configure') : false,
)
const canAccept = canRun

const scopeChoices = computed(() => scopes.value.map((s) => ({ value: s.value, label: s.label })))
const rootChoices = computed(() => [
  { value: '', label: 'Choose for me: the device that sees the most others' },
  ...(scope.value ? devicesInScope(tree.roots, scope.value) : []).map((d) => ({
    value: d.id,
    label: `${d.name} (${d.address})`,
  })),
])

// The first scope is taken when the tree arrives, and the newest scan of a scope is shown.
watch(
  scopes,
  (list) => {
    if (!scopeValue.value && list[0]) scopeValue.value = list[0].value
  },
  { immediate: true },
)
watch(
  scope,
  (s) => {
    rootId.value = ''
    selected.value = new Set()
    outcomes.value = null
    if (s) void topology.load(s)
    else topology.reset()
  },
  { immediate: true },
)
onBeforeUnmount(() => topology.reset())

async function run() {
  if (!scope.value) return
  const s = scope.value
  selected.value = new Set()
  outcomes.value = null
  const ok = await form.run(() => topology.start(s, rootId.value || null))
  if (ok !== undefined) toast.success('Reading the neighbour tables.')
}

const scan = computed(() => topology.detail?.scan ?? null)
const result = computed(() => topology.detail?.result ?? null)
const pct = computed(() =>
  scan.value && scan.value.devices_total > 0
    ? Math.min(100, Math.round((scan.value.devices_read / scan.value.devices_total) * 100))
    : scan.value?.status === 'finished'
      ? 100
      : 0,
)

const STATUS_LABEL: Record<string, string> = {
  queued: 'Waiting to start',
  running: 'Reading',
  finished: 'Finished',
  failed: 'Failed',
}

const withParent = computed(() => (result.value?.proposals ?? []).filter(hasParent))
const withoutParent = computed(() => (result.value?.proposals ?? []).filter((p) => !hasParent(p)))
const acceptable = computed(() => withParent.value.filter((p) => whyNotAcceptable(p) === null))

// Selection ------------------------------------------------------------------------------------
function toggle(id: string, on: boolean) {
  const next = new Set(selected.value)
  if (on) next.add(id)
  else next.delete(id)
  selected.value = next
}
function selectAll() {
  selected.value = new Set(acceptable.value.map((p) => p.device_id))
}
const selectedCount = computed(
  () => acceptable.value.filter((p) => selected.value.has(p.device_id)).length,
)

// Accepting ------------------------------------------------------------------------------------
async function accept(ids: string[]) {
  if (!scan.value || ids.length === 0) return
  const id = scan.value.id
  const r = await accepting.run(() => topology.accept(id, { device_ids: ids }))
  if (!r) return toast.fail(accepting.error.value)
  outcomes.value = r
  selected.value = new Set()
  const applied = r.filter((o) => o.status === 'applied').length
  if (applied) toast.success(applied === 1 ? 'Dependency added.' : `${applied} dependencies added.`)
}
const acceptSelected = () =>
  accept(acceptable.value.filter((p) => selected.value.has(p.device_id)).map((p) => p.device_id))

const outcomeSummary = computed(() => {
  const o = outcomes.value ?? []
  const n = (s: string) => o.filter((x) => x.status === s).length
  return { applied: n('applied'), already: n('already'), refused: o.filter((x) => x.reason) }
})

const confidenceClass = (c: string | null | undefined) =>
  c === 'high'
    ? 'text-foreground'
    : c === 'medium'
      ? 'text-muted-foreground'
      : 'text-status-warning'

function why(p: TopologyProposal): string | null {
  return whyNotAcceptable(p)
}

const loadError = computed<ApiError | null>(() => topology.error)
</script>

<template>
  <div class="mx-auto flex max-w-6xl flex-col gap-5 p-6">
    <header>
      <h1 class="text-[1.35rem] font-semibold">Topology</h1>
      <p class="text-muted-foreground max-w-prose">
        Probeward reads what each device knows about its neighbours over SNMP and proposes which
        device each one sits behind. You review the proposals and accept the ones that are right:
        accepting makes the device depend on its parent's master check, so an outage upstream does
        not page for everything below it. Nothing is applied by the scan itself.
      </p>
    </header>

    <StateBlock
      v-if="scopes.length === 0 && tree.built"
      state="empty"
      title="Nothing to scan"
      message="Topology scans read devices from the server, so they cover the local probe. Add devices to it first, with discovery or by hand."
    />

    <section
      v-else-if="scopes.length"
      class="bg-card border-border rounded-lg border p-4"
      data-testid="topology-form"
    >
      <form class="flex flex-col gap-4" @submit.prevent="run">
        <FormError :message="form.summary.value" />
        <div class="grid gap-4 sm:grid-cols-2">
          <FormField v-slot="{ id }" label="What to read" :error="form.field('group_id')">
            <AppSelect
              :id="id"
              v-model="scopeValue"
              :options="scopeChoices"
              data-testid="topology-scope"
            />
          </FormField>
          <FormField
            v-slot="{ id }"
            label="Top of the network"
            :error="form.field('root_device_id')"
            hint="Normally the core switch or router. Everything else is placed below it."
          >
            <AppSelect
              :id="id"
              v-model="rootId"
              :options="rootChoices"
              data-testid="topology-root"
            />
          </FormField>
        </div>
        <p class="text-muted-foreground text-[0.9rem]">
          Devices need an SNMP credential, set on them or inherited, and must offer LLDP, CDP or
          bridge tables. Devices without one are listed as not read.
        </p>
        <div>
          <AppButton
            type="submit"
            variant="primary"
            :disabled="!canRun || topology.active"
            :loading="form.busy.value"
            data-testid="read-topology"
            >Read topology</AppButton
          >
          <span v-if="!canRun" class="text-muted-foreground ml-3"
            >You need to be able to change this part of the tree to run a scan.</span
          >
        </div>
      </form>
    </section>

    <StateBlock v-if="topology.loading" state="loading" />
    <StateBlock
      v-else-if="loadError && !topology.detail"
      state="error"
      :message="loadError.message"
      @retry="scope && topology.load(scope)"
    />

    <section
      v-if="scan"
      class="bg-card border-border rounded-lg border p-4"
      data-testid="scan-progress"
      :data-status="scan.status"
    >
      <p>
        <strong :class="scan.status === 'failed' ? 'text-destructive' : ''">{{
          STATUS_LABEL[scan.status] ?? scan.status
        }}</strong>
        <span class="text-muted-foreground font-mono">
          &nbsp;{{ scan.devices_read }} of {{ scan.devices_total }} devices read, started
          {{ formatDateTime(scan.created_at) }}
        </span>
      </p>
      <div
        v-if="topology.active"
        class="bg-muted mt-2 h-1.5 overflow-hidden rounded-full"
        role="progressbar"
        :aria-valuenow="pct"
        aria-valuemin="0"
        aria-valuemax="100"
        aria-label="Devices read"
      >
        <div class="bg-primary h-full transition-[width]" :style="{ width: `${pct}%` }" />
      </div>
      <p v-if="scan.status === 'queued'" class="text-muted-foreground mt-2">
        If this stays waiting, the monitoring runtime is not running and nothing will be read.
      </p>
      <p v-if="scan.error" class="text-destructive mt-2" role="alert">{{ scan.error }}</p>
    </section>

    <template v-if="result">
      <section class="text-muted-foreground" data-testid="root-note">
        <p>{{ result.root_note }}</p>
        <ul v-if="result.notes.length" class="mt-1 list-disc pl-5" data-testid="scan-notes">
          <li v-for="n in result.notes" :key="n">{{ n }}</li>
        </ul>
      </section>

      <section
        v-if="outcomes"
        class="bg-card border-border rounded-lg border p-4"
        data-testid="accept-result"
      >
        <h2 class="font-semibold">
          {{ outcomeSummary.applied }} added<template v-if="outcomeSummary.already"
            >, {{ outcomeSummary.already }} already there</template
          ><template v-if="outcomeSummary.refused.length"
            >, {{ outcomeSummary.refused.length }} refused</template
          >
        </h2>
        <ul v-if="outcomeSummary.refused.length" class="mt-1">
          <li v-for="o in outcomeSummary.refused" :key="o.device_id">
            <span class="font-medium">{{ o.device_name }}</span>: {{ o.reason }}
          </li>
        </ul>
      </section>

      <section class="bg-card border-border rounded-lg border" data-testid="proposals">
        <header
          class="border-border flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5"
        >
          <h2 class="font-label">Proposed parents ({{ withParent.length }})</h2>
          <div v-if="canAccept && acceptable.length" class="flex items-center gap-2">
            <AppButton size="sm" data-testid="select-all" @click="selectAll"
              >Select all that can be accepted</AppButton
            >
            <AppButton
              size="sm"
              variant="primary"
              :disabled="selectedCount === 0"
              :loading="accepting.busy.value"
              data-testid="accept-selected"
              @click="acceptSelected"
              >Accept {{ selectedCount || '' }} selected</AppButton
            >
          </div>
        </header>
        <p v-if="withParent.length === 0" class="text-muted-foreground px-4 py-8 text-center">
          No parent could be proposed. The devices below say what was missing.
        </p>
        <div v-else class="overflow-x-auto">
          <table class="w-full text-left">
            <thead class="text-muted-foreground text-[0.85rem]">
              <tr class="border-border border-b">
                <th class="w-8 px-4 py-2"><span class="sr-only">Select</span></th>
                <th class="px-2 py-2 font-medium">Device</th>
                <th class="px-2 py-2 font-medium">Proposed parent</th>
                <th class="px-2 py-2 font-medium">Evidence</th>
                <th class="px-2 py-2 font-medium">Confidence</th>
                <th class="px-2 py-2 font-medium whitespace-nowrap">Dependency now</th>
                <th class="px-4 py-2"><span class="sr-only">Accept</span></th>
              </tr>
            </thead>
            <tbody class="divide-border divide-y">
              <tr
                v-for="p in withParent"
                :key="p.device_id"
                class="align-top"
                data-testid="proposal-row"
                :data-device="p.device_name"
              >
                <td class="px-4 py-2">
                  <input
                    v-if="canAccept && why(p) === null"
                    type="checkbox"
                    class="accent-[var(--primary)]"
                    :aria-label="`Select ${p.device_name}`"
                    :checked="selected.has(p.device_id)"
                    @change="toggle(p.device_id, ($event.target as HTMLInputElement).checked)"
                  />
                </td>
                <td class="px-2 py-2 whitespace-nowrap">
                  <RouterLink
                    :to="{ name: 'device', params: { id: p.device_id } }"
                    class="font-medium hover:underline"
                    >{{ p.device_name }}</RouterLink
                  >
                  <div class="text-muted-foreground font-mono text-[0.8rem]">{{ p.address }}</div>
                </td>
                <td class="px-2 py-2 whitespace-nowrap">
                  <RouterLink
                    v-if="p.parent_id"
                    :to="{ name: 'device', params: { id: p.parent_id } }"
                    class="hover:underline"
                    >{{ p.parent_name }}</RouterLink
                  >
                </td>
                <td class="px-2 py-2">
                  <span
                    class="border-border text-muted-foreground rounded border px-1 font-mono text-[0.78rem]"
                    >{{ PROTOCOL_LABEL[p.protocol ?? ''] ?? p.protocol }}</span
                  >
                  <span class="ml-1.5">{{ evidenceText(p) }}</span>
                  <p v-if="p.note" class="text-status-warning mt-0.5 max-w-sm text-[0.85rem]">
                    {{ p.note }}
                  </p>
                </td>
                <td class="px-2 py-2" :class="confidenceClass(p.confidence)">
                  {{ CONFIDENCE_LABEL[p.confidence ?? ''] ?? '' }}
                </td>
                <td class="px-2 py-2" data-testid="current-dependency">
                  {{ CURRENT_LABEL[p.current] ?? p.current }}
                  <ul v-if="p.current === 'different'" class="text-muted-foreground text-[0.85rem]">
                    <li v-for="d in p.current_dependencies" :key="d.dependency_id">
                      {{ d.on_device }}: {{ d.health_check_name }}
                    </li>
                  </ul>
                </td>
                <td class="px-4 py-2 text-right">
                  <AppButton
                    v-if="canAccept && why(p) === null"
                    size="sm"
                    :loading="accepting.busy.value"
                    data-testid="accept-row"
                    @click="accept([p.device_id])"
                    >Accept</AppButton
                  >
                  <span v-else class="text-muted-foreground text-[0.85rem]">{{ why(p) }}</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section
        v-if="withoutParent.length"
        class="bg-card border-border rounded-lg border"
        data-testid="no-parent"
      >
        <header class="border-border border-b px-4 py-2.5">
          <h2 class="font-label">No parent proposed ({{ withoutParent.length }})</h2>
        </header>
        <ul class="divide-border divide-y">
          <li v-for="p in withoutParent" :key="p.device_id" class="px-4 py-2">
            <span class="font-medium">{{ p.device_name }}</span>
            <span class="text-muted-foreground ml-2 font-mono text-[0.8rem]">{{ p.address }}</span>
            <p class="text-muted-foreground text-[0.9rem]">{{ p.reason }}</p>
          </li>
        </ul>
      </section>

      <section
        v-if="result.not_read.length"
        class="bg-card border-border rounded-lg border"
        data-testid="not-read"
      >
        <header class="border-border border-b px-4 py-2.5">
          <h2 class="font-label">Not read ({{ result.not_read.length }})</h2>
        </header>
        <ul class="divide-border divide-y">
          <li v-for="n in result.not_read" :key="n.device_id" class="px-4 py-2">
            <span class="font-medium">{{ n.device_name }}</span>
            <span class="text-muted-foreground ml-2 font-mono text-[0.8rem]">{{ n.address }}</span>
            <p class="text-muted-foreground text-[0.9rem]">Not read: {{ n.reason }}.</p>
          </li>
        </ul>
      </section>
    </template>
  </div>
</template>
