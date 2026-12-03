<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Copy, Plus } from '@lucide/vue'
import { api, ApiError } from '@/api/client'
import type { ProbeInfo, Warden, WardenWithToken } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import AppSwitch from '@/components/ui/AppSwitch.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { ageOf, formatDateTime } from '@/lib/format'
import { harnessLabel } from '@/lib/warden'
import { useNow } from '@/lib/useNow'
import { useSubmit } from '@/lib/useSubmit'
import { useConfirmStore } from '@/stores/confirm'
import { useToastStore } from '@/stores/toast'

const toast = useToastStore()
const confirm = useConfirmStore()
const now = useNow()

const wardens = ref<Warden[]>([])
const probes = ref<ProbeInfo[]>([])
const switchOn = ref(true)
const loading = ref(true)
const error = ref<ApiError | null>(null)

async function load() {
  try {
    const [w, p, s] = await Promise.all([
      api.get('/api/v1/wardens'),
      api.get('/api/v1/probes'),
      api.get('/api/v1/settings/warden'),
    ])
    wardens.value = w
    probes.value = p
    switchOn.value = s.enabled
    error.value = null
  } catch (e) {
    error.value = e instanceof ApiError ? e : null
  } finally {
    loading.value = false
  }
}
onMounted(load)

// The switch for all Wardens -----------------------------------------------------------------
const switching = ref(false)

async function setSwitch(on: boolean) {
  if (!on) {
    const ok = await confirm.ask({
      title: 'Switch off every Warden?',
      message:
        'Every session that has not ended is cancelled, and Wardens at work are told to stop at their next call. No new session is created until you switch them on again.',
      confirmLabel: 'Switch off',
      destructive: true,
    })
    if (!ok) {
      // The switch was already moved by the click; put it back.
      switchOn.value = true
      return
    }
  }
  switching.value = true
  try {
    const r = await api.put('/api/v1/settings/warden', { enabled: on })
    switchOn.value = r.enabled
    toast.success(
      r.enabled
        ? 'Wardens are switched on.'
        : `Wardens are switched off. ${r.sessions_cancelled} ${r.sessions_cancelled === 1 ? 'session' : 'sessions'} cancelled.`,
    )
  } catch (e) {
    switchOn.value = !on
    toast.fail(e)
  } finally {
    switching.value = false
  }
}

// Creating one -------------------------------------------------------------------------------
const creating = ref(false)
const create = useSubmit()
const probeId = ref('')
const name = ref('')
/** The token just issued, by create or rotate. It is shown once and never fetched again. */
const issued = ref<WardenWithToken | null>(null)

const freeProbes = computed(() =>
  probes.value
    .filter((p) => !wardens.value.some((w) => w.probe_id === p.id))
    .map((p) => ({ value: p.id, label: p.name })),
)

function startCreate() {
  create.reset()
  probeId.value = freeProbes.value[0]?.value ?? ''
  name.value = ''
  creating.value = true
}

async function submitCreate() {
  const r = await create.run(() =>
    api.post('/api/v1/wardens', {
      probe_id: probeId.value,
      ...(name.value.trim() ? { name: name.value.trim() } : {}),
    }),
  )
  if (r) {
    issued.value = r
    creating.value = false
    await load()
  }
}

// Row actions --------------------------------------------------------------------------------
async function rotate(w: Warden) {
  const ok = await confirm.ask({
    title: `Rotate the token of ${w.name}?`,
    message:
      'The old token stops working at once. Put the new one in the Warden’s token file and restart it.',
    confirmLabel: 'Rotate',
  })
  if (!ok) return
  try {
    issued.value = await api.post('/api/v1/wardens/{id}/token', undefined, {
      path: { id: w.id },
    })
  } catch (e) {
    toast.fail(e)
  }
  await load()
}

async function setEnabled(w: Warden, enabled: boolean) {
  if (!enabled) {
    const ok = await confirm.ask({
      title: `Disable ${w.name}?`,
      message: 'Its open sessions are cancelled, and it is handed nothing until you enable it.',
      confirmLabel: 'Disable',
      destructive: true,
    })
    if (!ok) return
  }
  try {
    await api.patch('/api/v1/wardens/{id}', { enabled }, { path: { id: w.id } })
    toast.success(enabled ? `${w.name} is enabled.` : `${w.name} is disabled.`)
  } catch (e) {
    toast.fail(e)
  }
  await load()
}

async function remove(w: Warden) {
  const ok = await confirm.ask({
    title: `Delete ${w.name}?`,
    message:
      'Its open sessions are cancelled and its finished ones are kept. The process stops being accepted at once.',
    confirmLabel: 'Delete',
    destructive: true,
  })
  if (!ok) return
  try {
    await api.delete('/api/v1/wardens/{id}', { path: { id: w.id } })
    toast.success(`${w.name} is deleted.`)
  } catch (e) {
    toast.fail(e)
  }
  await load()
}

async function copyToken() {
  if (!issued.value) return
  try {
    await navigator.clipboard.writeText(issued.value.token)
    toast.success('Token copied.')
  } catch {
    toast.error('Copying is blocked here; select the token and copy it by hand.')
  }
}
</script>

<template>
  <section class="flex flex-col gap-3">
    <p class="text-muted-foreground max-w-prose">
      A Warden is a separate process that runs beside a probe. When an incident opens on a sensor
      whose Warden policy asks for it, the Warden lets a coding harness investigate the hosts
      through a broker that holds the credentials, so the harness never sees one. Set the policy in
      the settings of a probe, group, device or sensor, and write playbooks under Playbooks.
    </p>

    <div
      class="bg-card border-border flex items-center justify-between gap-4 rounded-lg border p-4"
      data-testid="warden-switch"
    >
      <div>
        <p class="font-medium">All Wardens</p>
        <p class="text-muted-foreground">
          {{
            switchOn
              ? 'On. Sessions are created and handed to Wardens.'
              : 'Off. No session is created, and none is handed out.'
          }}
        </p>
      </div>
      <AppSwitch
        :model-value="switchOn"
        aria-label="Switch all Wardens on or off"
        :disabled="switching || loading"
        @update:model-value="setSwitch"
      />
    </div>

    <div class="flex items-center justify-between gap-4">
      <h2 class="font-label">Wardens</h2>
      <AppButton
        variant="primary"
        data-testid="add-warden"
        :disabled="loading || (!creating && freeProbes.length === 0 && probes.length > 0)"
        @click="creating ? (creating = false) : startCreate()"
        ><Plus class="size-3.5" aria-hidden="true" /> Add Warden</AppButton
      >
    </div>

    <form
      v-if="creating"
      class="bg-card border-border flex flex-wrap items-end gap-3 rounded-lg border p-4"
      data-testid="warden-form"
      @submit.prevent="submitCreate"
    >
      <div class="w-full"><FormError :message="create.summary.value" /></div>
      <FormField
        v-slot="{ id, invalid }"
        label="Probe"
        :error="create.field('probe_id')"
        hint="A probe has at most one Warden."
        required
        class="min-w-56"
        ><AppSelect :id="id" v-model="probeId" :options="freeProbes" :invalid="invalid"
      /></FormField>
      <FormField
        v-slot="{ id, invalid }"
        label="Name"
        :error="create.field('name')"
        hint="Leave empty for “Warden on” and the probe’s name."
        class="min-w-64 flex-1"
        ><AppInput :id="id" v-model="name" :invalid="invalid" autocomplete="off"
      /></FormField>
      <AppButton type="submit" variant="primary" :loading="create.busy.value"
        >Create and show the token</AppButton
      >
      <AppButton variant="ghost" @click="creating = false">Cancel</AppButton>
    </form>

    <StateBlock v-if="loading" state="loading" />
    <StateBlock v-else-if="error" state="error" :message="error.message" @retry="load" />
    <StateBlock
      v-else-if="wardens.length === 0"
      state="empty"
      message="No Warden is registered. Add one for a probe, then start the process on that probe’s machine."
    />
    <div v-else class="bg-card border-border overflow-x-auto rounded-lg border">
      <table class="w-full min-w-[48rem] text-left" data-testid="wardens-table">
        <thead>
          <tr class="text-muted-foreground border-border border-b">
            <th class="font-label px-4 py-2 font-normal">Warden</th>
            <th class="font-label px-2 py-2 font-normal">Enabled</th>
            <th class="font-label px-2 py-2 font-normal">Last seen</th>
            <th class="font-label px-2 py-2 font-normal">Version</th>
            <th class="font-label px-2 py-2 font-normal">Harnesses</th>
            <th class="px-2 py-2" />
          </tr>
        </thead>
        <tbody class="divide-border divide-y">
          <tr v-for="w in wardens" :key="w.id" :data-testid="`warden-${w.id}`">
            <td class="px-4 py-2 align-top">
              <span class="font-medium">{{ w.name }}</span>
              <span class="text-muted-foreground block text-[0.88rem]"
                >probe {{ w.probe_name }}, token {{ w.token_prefix }}…</span
              >
            </td>
            <td class="px-2 py-2 align-top">{{ w.enabled ? 'Yes' : 'No' }}</td>
            <td class="px-2 py-2 align-top">
              <template v-if="w.last_seen_at">
                {{ ageOf(w.last_seen_at, now) }} ago
                <span class="text-muted-foreground block text-[0.82rem]">{{
                  formatDateTime(w.last_seen_at)
                }}</span>
              </template>
              <span v-else class="text-muted-foreground">Never</span>
            </td>
            <td class="px-2 py-2 align-top font-mono text-[0.9rem]">
              {{ w.version ?? '' }}
              <span class="text-muted-foreground block font-sans text-[0.82rem]">{{
                w.hostname ?? ''
              }}</span>
            </td>
            <td class="px-2 py-2 align-top">
              {{ w.harnesses.length ? w.harnesses.map(harnessLabel).join(', ') : 'None reported' }}
            </td>
            <td class="px-2 py-2 text-right align-top whitespace-nowrap">
              <AppButton size="sm" variant="ghost" @click="rotate(w)">Rotate token</AppButton>
              <AppButton size="sm" variant="ghost" @click="setEnabled(w, !w.enabled)">{{
                w.enabled ? 'Disable' : 'Enable'
              }}</AppButton>
              <AppButton size="sm" variant="ghost" @click="remove(w)">Delete</AppButton>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <AppDialog
      :open="issued !== null"
      :title="`Token for ${issued?.warden.name ?? ''}`"
      description="This token is shown once."
      width="md"
      @update:open="(o: boolean) => !o && (issued = null)"
    >
      <div v-if="issued" class="flex flex-col gap-3">
        <p class="text-destructive font-medium" role="alert" data-testid="token-warning">
          It will not be shown again. Copy it now: Probeward keeps only a hash, and a lost token can
          only be replaced by rotating it.
        </p>
        <div class="flex items-center gap-2">
          <code
            class="bg-muted border-border min-w-0 flex-1 rounded border px-2 py-1 font-mono text-[0.85rem] break-all select-all"
            data-testid="warden-token"
            >{{ issued.token }}</code
          >
          <AppButton size="sm" data-testid="copy-token" @click="copyToken"
            ><Copy class="size-3.5" aria-hidden="true" /> Copy</AppButton
          >
        </div>
        <p class="text-muted-foreground">
          Put it in the Warden’s token file on the probe’s machine (readable by the Warden’s account
          only), then start <span class="font-mono">probeward warden</span>. The token works for the
          Warden’s own calls and nothing else.
        </p>
      </div>
      <template #footer>
        <AppButton variant="primary" @click="issued = null">Done</AppButton>
      </template>
    </AppDialog>
  </section>
</template>
