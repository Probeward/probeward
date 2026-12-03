<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { api } from '@/api/client'
import type { MaintenanceSessionDetail } from '@/api/types'
import LevelBadge from '@/components/status/LevelBadge.vue'
import AppButton from '@/components/ui/AppButton.vue'
import { ageOf, formatDateTime } from '@/lib/format'
import { needsFullRefetch } from '@/lib/live'
import { useNow } from '@/lib/useNow'
import {
  describeAction,
  harnessLabel,
  isTerminal,
  modeLabel,
  outcomeLabel,
  proposedAction,
  stateLabel,
  stateLevel,
} from '@/lib/warden'
import { useConfirmStore } from '@/stores/confirm'
import { useLiveStore } from '@/stores/live'
import { useSessionStore } from '@/stores/session'
import { useToastStore } from '@/stores/toast'

/**
 * The maintenance sessions a Warden ran, or is running, for one incident. What the Warden wrote
 * (the report, the summaries and output of its trail) comes from monitored systems and from a
 * model, so it is untrusted: it is shown as text and never as HTML.
 */
const props = defineProps<{ incidentId: string }>()

const session = useSessionStore()
const toast = useToastStore()
const confirm = useConfirmStore()
const now = useNow()
const admin = computed(() => session.holds('administer'))

const sessions = ref<MaintenanceSessionDetail[]>([])
const busy = ref<string | null>(null)
let generation = 0

async function load() {
  const mine = ++generation
  try {
    const page = await api.get('/api/v1/maintenance-sessions', {
      query: { incident_id: props.incidentId, limit: 50 },
    })
    const details = await Promise.all(
      page.items.map((s) => api.get('/api/v1/maintenance-sessions/{id}', { path: { id: s.id } })),
    )
    if (mine !== generation) return
    // The oldest first, so a later session reads as what followed the earlier one.
    sessions.value = details.sort((a, b) =>
      a.session.created_at.localeCompare(b.session.created_at),
    )
  } catch {
    // The incident page stays usable without its sessions; the next event tries again.
  }
}

let timer: ReturnType<typeof setTimeout> | null = null
function loadSoon() {
  if (timer) clearTimeout(timer)
  timer = setTimeout(() => void load(), 150)
}

let unsubscribe: (() => void) | null = null
onMounted(() => {
  void load()
  unsubscribe = useLiveStore().subscribe((m) => {
    if (needsFullRefetch(m)) loadSoon()
    else if (m.type === 'maintenance_session_changed' && m.incident_id === props.incidentId)
      loadSoon()
  })
})
onBeforeUnmount(() => {
  unsubscribe?.()
  if (timer) clearTimeout(timer)
})
watch(() => props.incidentId, load)

function replace(d: MaintenanceSessionDetail) {
  sessions.value = sessions.value.map((s) => (s.session.id === d.session.id ? d : s))
}

async function approve(d: MaintenanceSessionDetail) {
  busy.value = d.session.id
  try {
    replace(
      await api.post('/api/v1/maintenance-sessions/{id}/approve', undefined, {
        path: { id: d.session.id },
      }),
    )
    toast.success('Approved. The Warden will carry out the action.')
  } catch (e) {
    toast.fail(e)
    await load()
  } finally {
    busy.value = null
  }
}

async function reject(d: MaintenanceSessionDetail) {
  busy.value = d.session.id
  try {
    replace(
      await api.post(
        '/api/v1/maintenance-sessions/{id}/reject',
        {},
        { path: { id: d.session.id } },
      ),
    )
    toast.success('Rejected.')
  } catch (e) {
    toast.fail(e)
    await load()
  } finally {
    busy.value = null
  }
}

async function cancel(d: MaintenanceSessionDetail) {
  const ok = await confirm.ask({
    title: 'Cancel this session?',
    message:
      'A Warden at work is told to stop at its next call and drops the credentials it holds. An action it has started on a host is not undone.',
    confirmLabel: 'Cancel the session',
    destructive: true,
  })
  if (!ok) return
  busy.value = d.session.id
  try {
    replace(
      await api.post(
        '/api/v1/maintenance-sessions/{id}/cancel',
        {},
        { path: { id: d.session.id } },
      ),
    )
    toast.success('Cancelled.')
  } catch (e) {
    toast.fail(e)
    await load()
  } finally {
    busy.value = null
  }
}

function hostName(d: MaintenanceSessionDetail, role: string | null | undefined): string {
  if (!role) return ''
  const h = d.session.hosts.find((x) => x.role === role)
  return h ? `${role} (${h.name})` : role
}
</script>

<template>
  <section
    v-if="sessions.length"
    class="bg-card border-border rounded-lg border"
    data-testid="maintenance-sessions"
  >
    <header class="border-border border-b px-4 py-2.5">
      <h2 class="font-label">Maintenance sessions</h2>
      <p class="text-muted-foreground text-[0.88rem]">
        What a Warden found and did about this incident. It is written by a model from what the
        monitored systems said, so read it as a lead, not as a fact.
      </p>
    </header>

    <article
      v-for="d in sessions"
      :key="d.session.id"
      class="border-border flex flex-col gap-3 border-b p-4 last:border-b-0"
      :data-testid="`session-${d.session.id}`"
    >
      <div class="flex flex-wrap items-center gap-x-4 gap-y-1">
        <LevelBadge
          :level="stateLevel(d.session.state)"
          :label="stateLabel(d.session.state)"
          data-testid="session-state"
        />
        <span data-testid="session-mode"
          >Mode: {{ modeLabel(d.session.mode)
          }}<template v-if="d.session.harness"
            >, {{ harnessLabel(d.session.harness) }}</template
          ></span
        >
        <span v-if="d.session.outcome" data-testid="session-outcome">{{
          outcomeLabel(d.session.outcome)
        }}</span>
      </div>
      <dl class="text-muted-foreground grid grid-cols-[8rem_1fr] gap-y-0.5 text-[0.9rem]">
        <dt>Created</dt>
        <dd>
          {{ formatDateTime(d.session.created_at) }} ({{ ageOf(d.session.created_at, now) }} ago)
        </dd>
        <template v-if="d.session.claimed_at">
          <dt>Taken up</dt>
          <dd>{{ formatDateTime(d.session.claimed_at) }}</dd>
        </template>
        <template v-if="d.session.finished_at">
          <dt>Ended</dt>
          <dd>{{ formatDateTime(d.session.finished_at) }}</dd>
        </template>
        <template v-if="!isTerminal(d.session.state)">
          <dt>Deadline</dt>
          <dd>{{ formatDateTime(d.session.deadline_at) }}</dd>
        </template>
        <template v-if="d.session.decided_at">
          <dt>Decided</dt>
          <dd>
            {{ formatDateTime(d.session.decided_at)
            }}<template v-if="d.session.decided_by_name">
              by {{ d.session.decided_by_name }}</template
            >
          </dd>
        </template>
        <template v-if="d.session.releases.length">
          <dt>Credentials</dt>
          <dd>
            released {{ d.session.releases.length }}
            {{ d.session.releases.length === 1 ? 'time' : 'times' }}, by id only<template
              v-if="d.session.redactions"
              >; {{ d.session.redactions }} values were redacted from what it sent</template
            >
          </dd>
        </template>
      </dl>
      <p v-if="d.session.reason" class="text-muted-foreground" data-testid="session-reason">
        {{ d.session.reason }}
      </p>

      <div
        v-if="d.session.proposal"
        class="border-border flex flex-col gap-2 rounded-md border p-3"
        data-testid="proposal"
      >
        <h3 class="font-label">Proposed action</h3>
        <p>
          <span class="font-medium">{{
            proposedAction(d.session)?.title ?? d.session.proposal.action
          }}</span>
          <template v-if="proposedAction(d.session)">
            on {{ hostName(d, proposedAction(d.session)!.role) }}:
            <span class="font-mono">{{ describeAction(proposedAction(d.session)!) }}</span>
          </template>
        </p>
        <!-- The reason is the harness's own words: text, not markup. -->
        <p class="whitespace-pre-wrap" data-testid="proposal-reason">
          {{ d.session.proposal.reason }}
        </p>
        <div v-if="d.session.state === 'awaiting_approval'" class="flex items-center gap-2">
          <template v-if="admin">
            <AppButton
              variant="primary"
              :loading="busy === d.session.id"
              data-testid="approve"
              @click="approve(d)"
              >Approve</AppButton
            >
            <AppButton :disabled="busy === d.session.id" data-testid="reject" @click="reject(d)"
              >Reject</AppButton
            >
          </template>
          <span v-else class="text-muted-foreground">An administrator decides on this.</span>
          <span class="text-muted-foreground text-[0.88rem]"
            >Decide by {{ formatDateTime(d.session.deadline_at) }}.</span
          >
        </div>
      </div>

      <div v-if="d.session.report" data-testid="report">
        <h3 class="font-label mb-1">Report</h3>
        <pre
          class="bg-muted border-border max-h-[32rem] overflow-auto rounded border p-3 font-mono text-[0.85rem] break-words whitespace-pre-wrap"
          data-testid="report-text"
          >{{ d.session.report }}</pre>
      </div>

      <div v-if="d.events.length" data-testid="trail">
        <h3 class="font-label mb-1">Trail</h3>
        <ol class="divide-border border-border divide-y rounded border">
          <li v-for="e in d.events" :key="e.seq" class="px-3 py-1.5" data-testid="trail-event">
            <div class="flex flex-wrap items-baseline gap-x-3">
              <span class="text-muted-foreground font-mono text-[0.82rem]">{{
                formatDateTime(e.at)
              }}</span>
              <span class="font-mono text-[0.85rem]" :data-kind="e.kind">{{ e.kind }}</span>
              <span v-if="e.role" class="text-muted-foreground text-[0.88rem]">{{
                hostName(d, e.role)
              }}</span>
              <span class="min-w-0 break-words">{{ e.summary }}</span>
            </div>
            <details v-if="e.detail" class="mt-1">
              <summary class="text-muted-foreground cursor-pointer text-[0.88rem]">Detail</summary>
              <pre
                class="bg-muted border-border mt-1 max-h-80 overflow-auto rounded border p-2 font-mono text-[0.8rem] break-words whitespace-pre-wrap"
                >{{ e.detail }}</pre>
            </details>
          </li>
        </ol>
      </div>

      <div v-if="admin && !isTerminal(d.session.state)" class="flex gap-2">
        <AppButton
          variant="destructive"
          size="sm"
          :disabled="busy === d.session.id"
          data-testid="cancel-session"
          @click="cancel(d)"
          >Cancel the session</AppButton
        >
      </div>
    </article>
  </section>
</template>
