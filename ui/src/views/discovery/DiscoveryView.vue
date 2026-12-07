<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'
import { Check, Plus } from '@lucide/vue'
import { api, ApiError } from '@/api/client'
import type { DiscoveryJob } from '@/api/types'
import CredentialDialog from '@/components/dialogs/CredentialDialog.vue'
import DestinationDialog from '@/components/dialogs/DestinationDialog.vue'
import AppButton from '@/components/ui/AppButton.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { formatDateTime } from '@/lib/format'
import { discoveryOrigin, isActive, namespaceList } from '@/lib/discovery'
import { useSubmit } from '@/lib/useSubmit'
import { useCatalogStore } from '@/stores/catalog'
import { useLiveStore } from '@/stores/live'
import { useCrumbs } from '@/stores/layout'
import { useSessionStore } from '@/stores/session'
import { useToastStore } from '@/stores/toast'
import { useTreeStore } from '@/stores/tree'

useCrumbs(() => [{ label: 'Discovery' }])

const router = useRouter()
const route = useRoute()
const catalog = useCatalogStore()
const tree = useTreeStore()
const session = useSessionStore()
const toast = useToastStore()
const live = useLiveStore()
const form = useSubmit()
const canRun = computed(() => tree.mayAnywhere('configure'))

const STEPS = ['Where to look', 'Credentials', 'Who to tell'] as const
const step = ref(0)
const ranges = ref('')
const ports = ref('')
const groupId = ref('')
const credentialIds = ref<Set<string>>(new Set())
const namespaces = ref('')
const destinationId = ref('')
const addCredential = ref(false)
const addDestination = ref(false)

// "Discover sensors" on a device comes here naming it. Filled in once, when the tree is there,
// so that a later change pushed to the tree does not undo what has been typed since.
let filled = false
watch(
  () => tree.built,
  (built) => {
    if (!built || filled) return
    filled = true
    const id = route.query.device
    const from = typeof id === 'string' ? discoveryOrigin(built, id) : null
    if (!from) return
    ranges.value = from.address
    groupId.value = from.groupId
  },
  { immediate: true },
)

const groups = computed(() => {
  const out: { value: string; label: string }[] = [
    { value: '', label: 'Directly under the local probe' },
  ]
  const walk = (
    nodes: readonly { kind: string; id: string; name: string; children: readonly unknown[] }[],
    trail: string[],
  ) => {
    for (const n of nodes) {
      if (n.kind === 'group') {
        const here = [...trail, n.name]
        out.push({ value: n.id, label: here.join(' / ') })
        walk(n.children as never, here)
      } else if (n.kind === 'probe') walk(n.children as never, trail)
    }
  }
  walk(tree.roots, [])
  return out
})

const readCredentials = computed(() =>
  catalog.credentials.filter((c) =>
    /^(snmp_|ssh_|windows$|vsphere$|tls_client$|secret$|kubernetes$)/.test(c.kind),
  ),
)
const hasSecret = computed(() => readCredentials.value.some((c) => c.kind === 'secret'))
/** A Kubernetes credential is ticked, so the namespaces to read can be chosen. */
const kubernetesTicked = computed(() =>
  readCredentials.value.some((c) => c.kind === 'kubernetes' && credentialIds.value.has(c.id)),
)
const namespaceNames = computed(() =>
  kubernetesTicked.value ? namespaceList(namespaces.value) : [],
)
const destinationOptions = computed(() => [
  { value: '', label: 'Nobody for now' },
  ...catalog.destinations.map((d) => ({ value: d.id, label: `${d.name} (${d.kind})` })),
])

function toggleCredential(id: string, on: boolean) {
  const next = new Set(credentialIds.value)
  if (on) next.add(id)
  else next.delete(id)
  credentialIds.value = next
}

const rangeList = computed(() =>
  ranges.value
    .split(/[\n,;]+/)
    .map((r) => r.trim())
    .filter(Boolean),
)
/** `null` for the defaults; otherwise the ports typed, or `'bad'` when one is not a port. */
const portList = computed<number[] | null | 'bad'>(() => {
  const parts = ports.value
    .split(/[\s,;]+/)
    .map((p) => p.trim())
    .filter(Boolean)
  if (parts.length === 0) return null
  const nums = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : NaN))
  return nums.every((n) => n >= 1 && n <= 65535) ? nums : 'bad'
})
const stepOk = computed(() =>
  step.value === 0
    ? rangeList.value.length > 0 && portList.value !== 'bad'
    : step.value === 1
      ? namespaceNames.value !== 'bad'
      : true,
)
/** The job's options: only what differs from the defaults. */
const options = computed(() => {
  const o: { tcp_ports?: number[]; kubernetes_namespaces?: string[] } = {}
  if (Array.isArray(portList.value)) o.tcp_ports = portList.value
  if (Array.isArray(namespaceNames.value) && namespaceNames.value.length)
    o.kubernetes_namespaces = namespaceNames.value
  return Object.keys(o).length ? { options: o } : {}
})

// Past jobs ------------------------------------------------------------------------------------
const jobs = ref<DiscoveryJob[]>([])
const jobsLoading = ref(true)
const jobsError = ref<ApiError | null>(null)
async function loadJobs() {
  try {
    jobs.value = await api.get('/api/v1/discovery/jobs', { query: { limit: 20 } })
    jobsError.value = null
  } catch (e) {
    jobsError.value = e instanceof ApiError ? e : null
  } finally {
    jobsLoading.value = false
  }
}
let unsubscribe: (() => void) | null = null
onMounted(() => {
  void catalog.load().catch(() => undefined)
  void loadJobs()
  unsubscribe = live.subscribe((m) => {
    if (m.type === 'discovery_progress') void loadJobs()
  })
})
onBeforeUnmount(() => unsubscribe?.())

// Start ----------------------------------------------------------------------------------------
async function start() {
  // Applying the results makes the destination a notification rule on the target group (or
  // the probe), where everything discovered inherits it.
  const job = await form.run(() =>
    api.post('/api/v1/discovery/jobs', {
      ranges: rangeList.value,
      credential_ids: [...credentialIds.value],
      target_group_id: groupId.value || null,
      notify_destination_id: destinationId.value || null,
      ...options.value,
    }),
  )
  if (job) {
    toast.success('Discovery started.')
    await router.push({ name: 'discovery-job', params: { id: job.id } })
  }
}

const STATUS_LABEL: Record<string, string> = {
  queued: 'Queued',
  running: 'Running',
  finished: 'Finished',
  failed: 'Failed',
  cancelled: 'Cancelled',
}
</script>

<template>
  <div class="mx-auto flex max-w-4xl flex-col gap-5 p-6">
    <header>
      <h1 class="text-[1.35rem] font-semibold">Discovery</h1>
      <p class="text-muted-foreground max-w-prose">
        Give Probeward an address range and read-only credentials. It finds what answers, matches
        devices to templates and proposes sensors with sensible limits. Nothing is added until you
        apply the results.
      </p>
    </header>

    <section v-if="canRun" class="bg-card border-border rounded-lg border" data-testid="wizard">
      <ol class="border-border flex border-b" aria-label="Steps">
        <li
          v-for="(s, i) in STEPS"
          :key="s"
          class="flex flex-1 items-center gap-2 px-4 py-2.5"
          :class="i === step ? 'font-medium' : 'text-muted-foreground'"
          :aria-current="i === step ? 'step' : undefined"
        >
          <span
            class="flex size-5 items-center justify-center rounded-full border font-mono text-[0.78rem]"
            :class="i === step ? 'border-primary text-primary' : ''"
          >
            <Check v-if="i < step" class="size-3" aria-hidden="true" /><template v-else>{{
              i + 1
            }}</template>
          </span>
          {{ s }}
        </li>
      </ol>
      <form class="flex flex-col gap-4 p-4" @submit.prevent="step < 2 ? (step += 1) : start()">
        <FormError :message="form.summary.value" />

        <template v-if="step === 0">
          <FormField
            v-slot="{ id, invalid }"
            label="Address ranges"
            :error="form.field('ranges')"
            hint="One per line: 192.0.2.0/24, 192.0.2.10-20, or a single address. Up to 4096 addresses in all."
            required
          >
            <textarea
              :id="id"
              v-model="ranges"
              rows="3"
              class="border-input bg-background w-full rounded-md border px-2.5 py-1.5 font-mono"
              :aria-invalid="invalid"
              placeholder="192.0.2.0/24"
              data-testid="ranges"
            />
          </FormField>
          <FormField
            v-slot="{ id }"
            label="Put new devices in"
            :error="form.field('target_group_id')"
            hint="Settings and notification rules on this group apply to everything found."
          >
            <AppSelect :id="id" v-model="groupId" :options="groups" />
          </FormField>
          <FormField
            v-slot="{ id, invalid }"
            label="TCP ports to probe"
            :error="
              portList === 'bad'
                ? 'Each port is a whole number from 1 to 65535.'
                : form.field('options.tcp_ports')
            "
            hint="Optional, separated by commas. Leave empty for the well-known service ports."
          >
            <AppInput
              :id="id"
              v-model="ports"
              mono
              :invalid="invalid"
              placeholder="22, 80, 443"
              data-testid="tcp-ports"
            />
          </FormField>
        </template>

        <template v-else-if="step === 1">
          <p class="text-muted-foreground">
            Use read-only accounts. Probeward tries each one against each address, and tells you
            which worked. Skip this to find only what answers ping and TCP ports. To read a Proxmox
            VE host, tick a secret credential that holds its API token; to read an ESXi host or
            vCenter, tick a vSphere credential; to read a Docker host's containers, tick a TLS
            client credential; to read a Kubernetes cluster's nodes and workloads, tick a Kubernetes
            credential.
          </p>
          <ul v-if="readCredentials.length" class="flex flex-col gap-1">
            <li v-for="c in readCredentials" :key="c.id">
              <label class="flex items-center gap-2">
                <input
                  type="checkbox"
                  class="accent-[var(--primary)]"
                  :checked="credentialIds.has(c.id)"
                  @change="toggleCredential(c.id, ($event.target as HTMLInputElement).checked)"
                />
                {{ c.name }}
                <span class="text-muted-foreground font-mono text-[0.8rem]">{{ c.kind }}</span>
              </label>
            </li>
          </ul>
          <p
            v-if="hasSecret"
            class="text-muted-foreground text-[0.88rem]"
            data-testid="secret-note"
          >
            A <span class="font-mono">secret</span> credential is only used when it holds a Proxmox
            VE API token (<span class="font-mono">user@realm!tokenid=secret</span>): where port 8006
            answers as Proxmox, discovery reads its nodes, guests and storages with it and proposes
            sensors for them. Use a read-only token (the PVEAuditor role).
          </p>
          <FormField
            v-if="kubernetesTicked"
            v-slot="{ id, invalid }"
            label="Kubernetes namespaces"
            :error="
              namespaceNames === 'bad'
                ? 'Each is a namespace name: lower-case letters, digits and -, at most 32 of them.'
                : form.field('options.kubernetes_namespaces')
            "
            hint="Optional, separated by commas. The Deployments, StatefulSets and DaemonSets of these are proposed. Leave empty for every namespace but kube-system, kube-public and kube-node-lease."
          >
            <AppInput
              :id="id"
              v-model="namespaces"
              mono
              :invalid="invalid"
              placeholder="shop, payments"
              data-testid="k8s-namespaces"
            />
          </FormField>
          <p v-if="!readCredentials.length" class="text-muted-foreground">
            No SNMP, SSH, Windows, vSphere, TLS client, secret or Kubernetes credentials exist yet.
          </p>
          <div v-if="session.can('admin')">
            <AppButton size="sm" @click="addCredential = true"
              ><Plus class="size-3.5" aria-hidden="true" /> Create a credential</AppButton
            >
          </div>
          <p v-else class="text-muted-foreground text-[0.88rem]">
            Ask an administrator to add credentials.
          </p>
        </template>

        <template v-else>
          <p class="text-muted-foreground">
            Incidents on what is found will be sent to this destination. You can send it a test
            message right after.
          </p>
          <FormField v-slot="{ id }" label="Notification destination">
            <AppSelect :id="id" v-model="destinationId" :options="destinationOptions" />
          </FormField>
          <div v-if="session.can('admin')">
            <AppButton size="sm" @click="addDestination = true"
              ><Plus class="size-3.5" aria-hidden="true" /> Create a destination</AppButton
            >
          </div>
          <p
            v-if="!destinationId"
            class="border-status-warning/40 bg-status-warning/10 rounded-md border px-3 py-2"
            data-testid="no-destination-note"
          >
            With nobody chosen, incidents open but no one is told. You can add a destination later
            in
            <RouterLink
              to="/settings/destinations"
              class="text-foreground underline underline-offset-2"
              >Settings</RouterLink
            >.
          </p>
        </template>

        <div class="flex justify-between">
          <AppButton :disabled="step === 0" @click="step -= 1">Back</AppButton>
          <AppButton
            type="submit"
            variant="primary"
            :disabled="!stepOk"
            :loading="form.busy.value"
            :data-testid="step < 2 ? 'next' : 'start-discovery'"
          >
            {{ step < 2 ? 'Next' : 'Start discovery' }}
          </AppButton>
        </div>
      </form>
    </section>
    <p v-else class="text-muted-foreground">
      Viewers can look at discovery results but cannot start a discovery.
    </p>

    <section class="bg-card border-border rounded-lg border" data-testid="jobs">
      <header class="border-border border-b px-4 py-2.5">
        <h2 class="font-label">Recent discoveries</h2>
      </header>
      <StateBlock v-if="jobsLoading" state="loading" />
      <StateBlock
        v-else-if="jobsError"
        state="error"
        :message="jobsError.message"
        @retry="loadJobs"
      />
      <p v-else-if="jobs.length === 0" class="text-muted-foreground px-4 py-8 text-center">
        No discovery has run yet.
      </p>
      <ul v-else class="divide-border divide-y">
        <li
          v-for="j in jobs"
          :key="j.id"
          class="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-2"
        >
          <RouterLink
            :to="{ name: 'discovery-job', params: { id: j.id } }"
            class="font-mono hover:underline"
            >{{ j.ranges.join(', ') }}</RouterLink
          >
          <span
            :class="
              isActive(j.status)
                ? 'text-foreground font-medium'
                : j.status === 'failed'
                  ? 'text-destructive'
                  : 'text-muted-foreground'
            "
            >{{ STATUS_LABEL[j.status] ?? j.status }}</span
          >
          <span class="text-muted-foreground font-mono text-[0.85rem]"
            >{{ j.addresses_responded }} of {{ j.addresses_total }} responded</span
          >
          <span class="text-muted-foreground ml-auto font-mono text-[0.85rem]">{{
            formatDateTime(j.created_at)
          }}</span>
        </li>
      </ul>
    </section>

    <CredentialDialog
      v-if="addCredential"
      :kinds="[
        'snmp_v2c',
        'snmp_v3',
        'ssh_password',
        'ssh_key',
        'windows',
        'vsphere',
        'tls_client',
        'kubernetes',
      ]"
      @close="addCredential = false"
      @saved="(c) => toggleCredential(c.id, true)"
    />
    <DestinationDialog
      v-if="addDestination"
      @close="addDestination = false"
      @saved="(d) => (destinationId = d.id)"
    />
  </div>
</template>
