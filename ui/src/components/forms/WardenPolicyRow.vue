<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { RouterLink } from 'vue-router'
import { api } from '@/api/client'
import type {
  EffectiveSettings,
  HarnessKind,
  NodeKind,
  NodeSettings,
  NodeSettingsResult,
  StoredPlaybook,
  WardenMode,
} from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import { describeSource } from '@/lib/inherit'
import {
  DEFAULT_START_DELAY_SECS,
  HARNESSES,
  MAX_START_DELAY_SECS,
  MODES,
  policyText,
} from '@/lib/warden'
import { useSubmit } from '@/lib/useSubmit'
import { useSessionStore } from '@/stores/session'
import { useToastStore } from '@/stores/toast'
import { useTreeStore } from '@/stores/tree'

/**
 * The Warden policy of a node: what a Warden may do about incidents below it. It is inherited
 * like the other settings, but only administrators set it, because it decides what may be done
 * to the hosts underneath. Everyone else sees it with its source.
 */
const props = defineProps<{
  kind: NodeKind
  id: string
  name: string
  version: number
  settings: NodeSettings
  effective: EffectiveSettings
}>()
const emit = defineEmits<{ saved: [result: NodeSettingsResult]; changed: [] }>()

const session = useSessionStore()
const toast = useToastStore()
const tree = useTreeStore()
const form = useSubmit()

const self = computed(() => ({ type: props.kind, id: props.id }))
const here = computed(() => tree.actionsOf(props.kind, props.id))
const canEdit = computed(
  () =>
    session.holds('administer') &&
    here.value.includes(props.kind === 'probe' ? 'manage' : 'configure'),
)

const policy = computed(() => props.effective.warden?.value ?? null)
const source = computed(() => describeSource(props.effective.warden.source, self.value))
const overridden = computed(() => Boolean(props.settings.warden))

// Only administrators may list playbooks, so others see a policy that names one without its
// name. The list is asked for only when it is needed: to name a playbook, or to choose one.
const playbooks = ref<StoredPlaybook[]>([])
async function loadPlaybooks() {
  if (!session.holds('administer')) return
  try {
    playbooks.value = await api.get('/api/v1/playbooks')
  } catch {
    // The names are a convenience; the policy is shown without them.
  }
}
onMounted(() => {
  if (policy.value?.playbook) void loadPlaybooks()
})
function playbookName(id: string): string {
  return playbooks.value.find((p) => p.id === id)?.playbook.name ?? 'named in the policy'
}
const text = computed(() => policyText(policy.value, playbookName))

const editing = ref(false)
const mode = ref<WardenMode>('off')
const playbook = ref('')
const harness = ref<'' | HarnessKind>('')
// Minutes in the form, seconds in the policy.
const delayMinutes = ref<string | number>(DEFAULT_START_DELAY_SECS / 60)
const delayError = ref('')

function startEdit() {
  form.reset()
  delayError.value = ''
  const p = policy.value
  mode.value = p?.mode ?? 'report'
  playbook.value = p?.playbook ?? ''
  harness.value = p?.harness ?? ''
  delayMinutes.value = (p?.start_delay_secs ?? DEFAULT_START_DELAY_SECS) / 60
  editing.value = true
  void loadPlaybooks()
}

async function send(warden: NodeSettings['warden'], done: string) {
  const r = await form.run(() =>
    api.patch(
      '/api/v1/nodes/{kind}/{id}/settings',
      { settings: { warden }, version: props.version },
      { path: { kind: props.kind, id: props.id } },
    ),
  )
  if (r) {
    emit('saved', r)
    emit('changed')
    toast.success(done)
    editing.value = false
  }
}

/** The delay in seconds, or `null` when the field does not hold a number of minutes in range. */
function delaySecs(): number | null {
  const raw = String(delayMinutes.value).trim()
  const minutes = raw === '' ? NaN : Number(raw)
  if (!Number.isFinite(minutes)) return null
  const secs = Math.round(minutes * 60)
  return secs >= 0 && secs <= MAX_START_DELAY_SECS ? secs : null
}

function save() {
  const off = mode.value === 'off'
  const delay = off ? DEFAULT_START_DELAY_SECS : delaySecs()
  if (delay === null) {
    delayError.value = `The start delay must be between 0 and ${MAX_START_DELAY_SECS / 60} minutes.`
    return
  }
  delayError.value = ''
  return send(
    {
      mode: mode.value,
      ...(!off && playbook.value ? { playbook: playbook.value } : {}),
      ...(!off && harness.value ? { harness: harness.value } : {}),
      start_delay_secs: delay,
    },
    `Warden policy set on ${props.name}.`,
  )
}

function reset() {
  return send(null, 'Warden policy now inherited.')
}

const playbookOptions = computed(() => [
  { value: '', label: 'None: report only' },
  ...playbooks.value.map((p) => ({ value: p.id, label: p.playbook.name })),
])
const harnessOptions = [
  { value: '', label: 'The first one the Warden has' },
  ...HARNESSES.map((h) => ({ value: h.value as string, label: h.label })),
]
const modeHint = computed(() => MODES.find((m) => m.value === mode.value)?.hint ?? '')
</script>

<template>
  <div class="px-4 py-2.5" data-testid="setting-warden">
    <div class="flex flex-wrap items-center gap-x-4 gap-y-1">
      <dt class="w-48 shrink-0 font-medium">Warden policy</dt>
      <dd class="flex min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-1">
        <template v-if="!editing">
          <span class="font-mono" data-testid="effective-value">{{ text }}</span>
          <span
            class="text-[0.88rem]"
            :class="source.tone === 'own' ? 'text-foreground font-medium' : 'text-muted-foreground'"
            data-testid="source"
          >
            <RouterLink
              v-if="source.link"
              :to="{ name: source.link.type, params: { id: source.link.id } }"
              class="underline"
              >{{ source.text }}</RouterLink
            >
            <template v-else>{{ source.text }}</template>
          </span>
        </template>
        <form v-else novalidate class="flex min-w-0 flex-1 flex-col gap-2" @submit.prevent="save">
          <div class="flex flex-wrap items-center gap-2">
            <AppSelect
              v-model="mode"
              :options="MODES.map((m) => ({ value: m.value, label: m.label }))"
              aria-label="Warden mode"
              class="max-w-40"
              data-testid="warden-mode"
            />
            <template v-if="mode !== 'off'">
              <AppSelect
                v-model="playbook"
                :options="playbookOptions"
                aria-label="Playbook"
                class="max-w-56"
                data-testid="warden-playbook"
              />
              <AppSelect
                v-model="harness"
                :options="harnessOptions"
                aria-label="Harness"
                class="max-w-56"
                data-testid="warden-harness"
              />
              <label class="flex items-center gap-2 whitespace-nowrap">
                <span class="text-muted-foreground text-[0.88rem]">Start after</span>
                <AppInput
                  v-model="delayMinutes"
                  type="number"
                  :min="0"
                  :max="MAX_START_DELAY_SECS / 60"
                  :invalid="Boolean(delayError)"
                  aria-label="Start delay in minutes"
                  class="w-20"
                  data-testid="warden-delay"
                />
                <span class="text-muted-foreground text-[0.88rem]">minutes open</span>
              </label>
            </template>
          </div>
          <p class="text-muted-foreground text-[0.88rem]">
            {{ modeHint }}
            <template v-if="mode !== 'off'"
              >No session is queued until the incident has been open this long, so a blip that heals
              by itself costs nothing; 0 starts at once.</template
            >
            A policy set here replaces the inherited one as a whole.
            <template v-if="(mode === 'propose' || mode === 'fix') && !playbook"
              >Without a playbook the session only reports.</template
            >
          </p>
          <p
            v-if="delayError"
            class="text-destructive"
            role="alert"
            data-testid="warden-delay-error"
          >
            {{ delayError }}
          </p>
          <p v-else-if="form.error.value" class="text-destructive" role="alert">
            {{
              form.error.value.fields.find((f) => f.field.includes('warden'))?.message ??
              form.error.value.message
            }}
          </p>
          <div class="flex gap-2">
            <AppButton
              type="submit"
              size="sm"
              variant="primary"
              :loading="form.busy.value"
              data-testid="save-warden"
              >Save here</AppButton
            >
            <AppButton size="sm" variant="ghost" @click="editing = false">Cancel</AppButton>
          </div>
        </form>
      </dd>
      <div v-if="canEdit && !editing" class="flex gap-1">
        <AppButton size="sm" variant="secondary" data-testid="override-warden" @click="startEdit">{{
          overridden ? 'Change' : 'Override'
        }}</AppButton>
        <AppButton
          v-if="overridden"
          size="sm"
          variant="ghost"
          data-testid="reset-warden"
          @click="reset"
          >Reset to inherited</AppButton
        >
      </div>
    </div>
  </div>
</template>
