<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { Copy, Plus } from '@lucide/vue'
import { api, ApiError } from '@/api/client'
import type { PairingToken, ProbeInfo } from '@/api/types'
import LevelBadge from '@/components/status/LevelBadge.vue'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import AppInput from '@/components/ui/AppInput.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { ageOf, formatBytes, formatDateTime } from '@/lib/format'
import { connectionView, linuxInstallCommand } from '@/lib/probes'
import { useNow } from '@/lib/useNow'
import { useSubmit } from '@/lib/useSubmit'
import { useConfirmStore } from '@/stores/confirm'
import { useLiveStore } from '@/stores/live'
import { useSessionStore } from '@/stores/session'
import { useSystemStore } from '@/stores/system'
import { useToastStore } from '@/stores/toast'

const session = useSessionStore()
const system = useSystemStore()
const toast = useToastStore()
const confirm = useConfirmStore()
const now = useNow()
const admin = computed(() => session.can('admin'))

const probes = ref<ProbeInfo[]>([])
const loading = ref(true)
const error = ref<ApiError | null>(null)

async function load() {
  try {
    probes.value = await api.get('/api/v1/probes')
    error.value = null
  } catch (e) {
    error.value = e instanceof ApiError ? e : null
  } finally {
    loading.value = false
  }
}

let unsubscribe: (() => void) | null = null
onMounted(() => {
  void load()
  unsubscribe = useLiveStore().subscribe((m) => {
    if (m.type === 'probe_changed' || m.type === 'resync' || m.type === 'reconnected') void load()
  })
})
onUnmounted(() => unsubscribe?.())

const remote = computed(() => probes.value.filter((p) => !p.is_local))

// Pairing ------------------------------------------------------------------------------------
const creating = ref(false)
const create = useSubmit()
const name = ref('')
/** The token just issued. It is shown once and never fetched again. */
const issued = ref<PairingToken | null>(null)

async function submitCreate() {
  const r = await create.run(() => api.post('/api/v1/probes', { name: name.value.trim() }))
  if (r) {
    issued.value = r
    name.value = ''
    creating.value = false
    await load()
  }
}

async function newToken(p: ProbeInfo) {
  if (p.paired_at) {
    const ok = await confirm.ask({
      title: `Pair ${p.name} again?`,
      message:
        'Use this to replace the probe machine or its lost state directory. The current certificate stops working as soon as the new pairing completes.',
      confirmLabel: 'Issue token',
    })
    if (!ok) return
  }
  try {
    issued.value = await api.post('/api/v1/probes/{id}/pairing-token', undefined, {
      path: { id: p.id },
    })
  } catch (e) {
    toast.fail(e)
  }
  await load()
}

// The installer of the version this core runs, from its release. Until the status has loaded
// there is no version to name, and the command by hand below is all that is shown.
const installCommand = computed(() =>
  issued.value && system.status
    ? linuxInstallCommand(
        system.status.version,
        window.location.hostname,
        issued.value.pairing_token,
      )
    : '',
)

const command = computed(() =>
  issued.value
    ? [
        'PROBEWARD_PROBE_CORE_URL=<core address>:<probe port> \\',
        'PROBEWARD_PROBE_STATE_DIR=/var/lib/probeward-probe \\',
        `PROBEWARD_PROBE_PAIRING_TOKEN=${issued.value.pairing_token} \\`,
        'probeward probe',
      ].join('\n')
    : '',
)

// The Windows installer takes the same two values; docs/probes-windows.md has the details.
const windowsCommand = computed(() =>
  issued.value
    ? `msiexec /i probeward-probe-<version>-x64.msi /qn CORE=<core address>:<probe port> TOKEN=${issued.value.pairing_token}`
    : '',
)

function platformLabel(p: ProbeInfo): string {
  switch (p.platform) {
    case 'windows':
      return 'Windows'
    case 'linux':
      return 'Linux'
    default:
      return 'Not known until it connects'
  }
}

async function copyToken() {
  if (!issued.value) return
  try {
    await navigator.clipboard.writeText(issued.value.pairing_token)
    toast.success('Pairing token copied.')
  } catch {
    toast.error('Copying is blocked here; select the token and copy it by hand.')
  }
}

// Row actions --------------------------------------------------------------------------------
async function revoke(p: ProbeInfo) {
  const ok = await confirm.ask({
    title: `Revoke ${p.name}?`,
    message:
      'Its certificate is refused from now on and its connection is dropped at once. It saw the credentials of the sensors it ran, so rotate those if the machine is not trusted.',
    confirmLabel: 'Revoke',
    destructive: true,
  })
  if (!ok) return
  try {
    await api.post('/api/v1/probes/{id}/revoke', undefined, { path: { id: p.id } })
    toast.success(`${p.name} is revoked.`)
  } catch (e) {
    toast.fail(e)
  }
  await load()
}

async function setAutoUpdate(p: ProbeInfo, enabled: boolean) {
  try {
    await api.put('/api/v1/probes/{id}/auto-update', { enabled }, { path: { id: p.id } })
    toast.success(enabled ? `${p.name} updates itself.` : `${p.name} keeps its current version.`)
  } catch (e) {
    toast.fail(e)
  }
  await load()
}

async function remove(p: ProbeInfo) {
  const ok = await confirm.ask({
    title: `Delete ${p.name}?`,
    message:
      'Move its groups and devices to another probe first. Its certificate stops working at once.',
    confirmLabel: 'Delete',
    destructive: true,
  })
  if (!ok) return
  try {
    await api.delete('/api/v1/probes/{id}', { path: { id: p.id } })
    toast.success(`${p.name} is deleted.`)
  } catch (e) {
    toast.fail(e)
  }
  await load()
}

function lossText(p: ProbeInfo): string | null {
  const b = p.buffer
  if (!b.lost_samples) return null
  const range =
    b.lost_from && b.lost_until
      ? ` between ${formatDateTime(b.lost_from)} and ${formatDateTime(b.lost_until)}`
      : ''
  return `${b.lost_samples} samples lost${range} (buffer full)`
}
</script>

<template>
  <section class="flex flex-col gap-3">
    <div class="flex items-start justify-between gap-4">
      <p class="text-muted-foreground max-w-prose">
        A remote probe runs on a machine near the devices it polls and reports to this core over
        mutual TLS. It keeps polling while the connection is down and sends what it held when it is
        back. Devices and groups move between probes from the tree.
      </p>
      <AppButton v-if="admin" variant="primary" @click="creating = !creating"
        ><Plus class="size-3.5" aria-hidden="true" /> Add probe</AppButton
      >
    </div>

    <form
      v-if="creating"
      class="bg-card border-border flex flex-wrap items-end gap-3 rounded-lg border p-4"
      @submit.prevent="submitCreate"
    >
      <div class="w-full"><FormError :message="create.summary.value" /></div>
      <FormField
        v-slot="{ id, invalid }"
        label="Name"
        :error="create.field('name')"
        hint="Where it runs, like the site or building."
        required
        class="min-w-64 flex-1"
        ><AppInput :id="id" v-model="name" :invalid="invalid" autocomplete="off"
      /></FormField>
      <AppButton type="submit" variant="primary" :loading="create.busy.value"
        >Create and get a pairing token</AppButton
      >
      <AppButton variant="ghost" @click="creating = false">Cancel</AppButton>
    </form>

    <StateBlock v-if="loading" state="loading" />
    <StateBlock v-else-if="error" state="error" :message="error.message" @retry="load" />
    <StateBlock
      v-else-if="remote.length === 0"
      state="empty"
      message="No remote probes. Everything is polled from this core."
    />
    <div v-else class="bg-card border-border overflow-x-auto rounded-lg border">
      <table class="w-full min-w-[52rem] text-left" data-testid="probes-table">
        <thead>
          <tr class="text-muted-foreground border-border border-b">
            <th class="font-label px-4 py-2 font-normal">Probe</th>
            <th class="font-label px-2 py-2 font-normal">State</th>
            <th class="font-label px-2 py-2 font-normal">Version and platform</th>
            <th class="font-label px-2 py-2 font-normal">Held samples</th>
            <th class="px-2 py-2" />
          </tr>
        </thead>
        <tbody class="divide-border divide-y">
          <tr v-for="p in remote" :key="p.id" :data-testid="`probe-${p.id}`">
            <td class="px-4 py-2 align-top">
              <span class="font-medium">{{ p.name }}</span>
              <span class="text-muted-foreground block text-[0.88rem]"
                >{{ p.devices }} devices, {{ p.groups }} groups</span
              >
            </td>
            <td class="px-2 py-2 align-top">
              <LevelBadge
                v-if="connectionView(p.connection)"
                :level="connectionView(p.connection)!.level"
                :label="connectionView(p.connection)!.label"
              />
              <span class="text-muted-foreground block text-[0.88rem]">
                <template v-if="p.connection === 'connected' && p.connected_since"
                  >for {{ ageOf(p.connected_since, now) }}</template
                >
                <template v-else-if="p.last_seen"
                  >last seen {{ ageOf(p.last_seen, now) }} ago</template
                >
                <template v-else-if="p.connection === 'revoked'"
                  >since {{ formatDateTime(p.revoked_at) }}</template
                >
              </span>
              <span v-if="p.refusal" class="text-destructive block text-[0.88rem]">{{
                p.refusal
              }}</span>
              <span
                v-if="p.clock_skew_warning"
                class="text-warning block text-[0.88rem]"
                data-testid="clock-skew"
                >Its clock is {{ Math.round((p.clock_offset_ms ?? 0) / 1000) }} s off; samples are
                stamped in core time.</span
              >
            </td>
            <td class="px-2 py-2 align-top font-mono text-[0.9rem]">
              {{ p.version ?? '' }}
              <span
                class="text-muted-foreground block font-sans text-[0.88rem]"
                data-testid="probe-platform"
                >{{ platformLabel(p) }}</span
              >
              <span class="text-muted-foreground block text-[0.82rem]">{{ p.target ?? '' }}</span>
              <span v-if="p.update_status" class="text-muted-foreground block text-[0.82rem]">{{
                p.update_status
              }}</span>
            </td>
            <td class="px-2 py-2 align-top text-[0.9rem]">
              <template v-if="p.paired_at">
                {{ p.buffer.samples }} held, {{ formatBytes(p.buffer.bytes) }} of
                {{ formatBytes(p.buffer.cap_bytes) }}
                <span class="text-muted-foreground block text-[0.82rem]"
                  >{{ p.buffer.replayed_samples }} replayed,
                  {{ p.buffer.duplicate_samples }} duplicates,
                  {{ p.buffer.rejected_samples }} refused</span
                >
                <span v-if="lossText(p)" class="text-warning block text-[0.82rem]">{{
                  lossText(p)
                }}</span>
                <span
                  v-if="p.buffer.skipped_polls"
                  class="text-muted-foreground block text-[0.82rem]"
                  >{{ p.buffer.skipped_polls }} polls skipped without credentials</span
                >
              </template>
            </td>
            <td class="px-2 py-2 text-right align-top whitespace-nowrap">
              <template v-if="admin">
                <label
                  v-if="p.connection !== 'revoked'"
                  class="text-muted-foreground mr-2 inline-flex items-center gap-1 text-[0.9rem]"
                >
                  <input
                    type="checkbox"
                    :checked="p.auto_update"
                    @change="setAutoUpdate(p, ($event.target as HTMLInputElement).checked)"
                  />
                  Auto-update
                </label>
                <AppButton size="sm" variant="ghost" @click="newToken(p)">{{
                  p.paired_at || p.connection === 'revoked' ? 'Pair again' : 'New token'
                }}</AppButton>
                <AppButton
                  v-if="p.connection !== 'revoked'"
                  size="sm"
                  variant="ghost"
                  @click="revoke(p)"
                  >Revoke</AppButton
                >
                <AppButton size="sm" variant="ghost" @click="remove(p)">Delete</AppButton>
              </template>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <AppDialog
      :open="issued !== null"
      :title="`Pair ${issued?.probe.name ?? ''}`"
      description="This token is shown once. It works once, until it expires."
      width="md"
      @update:open="(o: boolean) => !o && (issued = null)"
    >
      <div v-if="issued" class="flex flex-col gap-3">
        <div class="flex items-center gap-2">
          <code
            class="bg-muted border-border min-w-0 flex-1 rounded border px-2 py-1 font-mono text-[0.85rem] break-all select-all"
            data-testid="pairing-token"
            >{{ issued.pairing_token }}</code
          >
          <AppButton size="sm" @click="copyToken"
            ><Copy class="size-3.5" aria-hidden="true" /> Copy</AppButton
          >
        </div>
        <p class="text-muted-foreground">
          Expires {{ formatDateTime(issued.expires_at) }}. Start the probe on its machine with the
          token; it is needed on the first start only. The token also pins this core's certificate
          authority, so the probe trusts nothing else.
        </p>
        <template v-if="installCommand">
          <p class="text-muted-foreground">
            On Linux, this installs the probe as a service and pairs it. It assumes the probe
            listener is on port 8443 of the address you opened this page at; change it if yours
            differs.
          </p>
          <pre
            class="bg-muted border-border overflow-x-auto rounded border p-2 font-mono text-[0.82rem] whitespace-pre-wrap break-all"
            data-testid="linux-install-command"
            >{{ installCommand }}</pre>
        </template>
        <p class="text-muted-foreground">
          {{ installCommand ? 'Or, with the binary already on the machine:' : 'On Linux:' }}
        </p>
        <pre
          class="bg-muted border-border overflow-x-auto rounded border p-2 font-mono text-[0.82rem]"
          >{{ command }}</pre>
        <p class="text-muted-foreground">
          On Windows, as an administrator, with the probe installer:
        </p>
        <pre
          class="bg-muted border-border overflow-x-auto rounded border p-2 font-mono text-[0.82rem] whitespace-pre-wrap break-all"
          data-testid="windows-command"
          >{{ windowsCommand }}</pre>
      </div>
      <template #footer>
        <AppButton variant="primary" @click="issued = null">Done</AppButton>
      </template>
    </AppDialog>
  </section>
</template>
