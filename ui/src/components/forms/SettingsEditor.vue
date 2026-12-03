<script setup lang="ts">
import { computed, ref } from 'vue'
import { RouterLink } from 'vue-router'
import { api } from '@/api/client'
import CredentialDialog from '@/components/dialogs/CredentialDialog.vue'
import {
  type CredentialValue,
  type NodeKind,
  type NodeSettings,
  type NodeSettingsResult,
  type EffectiveSettings,
  type NotifyRule,
} from '@/api/types'
import WardenPolicyRow from '@/components/forms/WardenPolicyRow.vue'
import AppButton from '@/components/ui/AppButton.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import FormError from '@/components/ui/FormError.vue'
import { choiceFromValue, choiceValue } from '@/lib/calendar'
import { formatDateTime } from '@/lib/format'
import {
  describeSource,
  parseWhole,
  settingRows,
  type SettingKey,
  type SettingRow,
} from '@/lib/inherit'
import { useSubmit } from '@/lib/useSubmit'
import { useCatalogStore } from '@/stores/catalog'
import { useDialogsStore } from '@/stores/dialogs'
import { useSessionStore } from '@/stores/session'
import { useTreeStore } from '@/stores/tree'
import { useToastStore } from '@/stores/toast'

/**
 * The inherited-settings editor. Each field shows its effective value, where it comes
 * from, and lets an operator override it here or clear the override to inherit again.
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

const catalog = useCatalogStore()
const session = useSessionStore()
const toast = useToastStore()
const dialogs = useDialogsStore()
const form = useSubmit()

const self = computed(() => ({ type: props.kind, id: props.id }))
const rows = computed(() => settingRows(props.effective, props.settings, self.value, catalog.names))
const tree = useTreeStore()
const here = computed(() => tree.actionsOf(props.kind, props.id))
// A probe's own settings are the branch's, so they need `manage`; below it `configure`.
const canEdit = computed(() => here.value.includes(props.kind === 'probe' ? 'manage' : 'configure'))
const canPause = computed(() => here.value.includes('control'))
/** Credentials go only where an administrator puts them: the API refuses everyone else. */
function editable(row: SettingRow): boolean {
  return canEdit.value && (row.def.type !== 'credential' || session.holds('administer'))
}

const editing = ref<SettingKey | null>(null)
const text = ref<string | number>('')
const credential = ref('')
/** The kinds a new credential may have, while its dialog is open. */
const adding = ref<CredentialValue['kind'][] | null>(null)
const rules = ref<NotifyRule[]>([])
const scheduleChoice = ref('')
const localError = ref('')

const scheduleOptions = computed(() => [
  { value: 'always', label: 'Always monitored' },
  ...catalog.schedules.map((s) => ({ value: s.id, label: s.name })),
])
const ruleScheduleOptions = computed(() => [
  { value: '', label: 'at any time' },
  ...catalog.schedules.map((s) => ({ value: s.id, label: `only during ${s.name}` })),
])

function startEdit(row: SettingRow) {
  form.reset()
  localError.value = ''
  editing.value = row.def.key
  const raw = row.overridden ? row.own : row.effectiveRaw
  switch (row.def.type) {
    case 'seconds':
    case 'count':
      text.value = typeof raw === 'number' ? String(raw) : ''
      break
    case 'credential':
      credential.value = typeof raw === 'string' ? raw : ''
      break
    case 'notify':
      rules.value = (Array.isArray(raw) ? (raw as NotifyRule[]) : []).map((r) => ({ ...r }))
      break
    case 'schedule':
      scheduleChoice.value = row.overridden
        ? choiceValue(row.own as Parameters<typeof choiceValue>[0])
        : typeof raw === 'string'
          ? raw
          : 'always'
      break
  }
}

function cancel() {
  editing.value = null
}

async function send(settings: Record<string, unknown>, done: string) {
  const r = await form.run(() =>
    api.patch(
      '/api/v1/nodes/{kind}/{id}/settings',
      { settings: settings, version: props.version },
      { path: { kind: props.kind, id: props.id } },
    ),
  )
  if (r) {
    emit('saved', r)
    emit('changed')
    toast.success(done)
    editing.value = null
  }
}

async function save(row: SettingRow) {
  let value: unknown
  if (row.def.type === 'seconds' || row.def.type === 'count') {
    const n = parseWhole(text.value, row.def)
    if (n === null) {
      localError.value = `Enter a whole number from ${row.def.min ?? 0} to ${row.def.max ?? 'any'}.`
      return
    }
    value = n
  } else if (row.def.type === 'credential') {
    if (!credential.value) {
      localError.value = 'Choose a credential, or reset to inherit one.'
      return
    }
    value = credential.value
  } else if (row.def.type === 'schedule') {
    value = choiceFromValue(scheduleChoice.value)
    if (value === null) {
      localError.value = 'Choose a schedule or "Always monitored", or reset to inherit.'
      return
    }
  } else {
    value = rules.value.map((r) => ({
      destination: r.destination,
      on_warning: Boolean(r.on_warning),
      ...(r.schedule ? { schedule: r.schedule } : {}),
    }))
  }
  localError.value = ''
  await send({ [row.def.key]: value }, `${row.def.label} set on ${props.name}.`)
}

async function reset(row: SettingRow) {
  await send({ [row.def.key]: null }, `${row.def.label} now inherited.`)
}

function credentialOptions(row: SettingRow) {
  const kinds = row.def.credentialKinds ?? []
  return catalog.credentials
    .filter((c) => kinds.includes(c.kind))
    .map((c) => ({ value: c.id, label: `${c.name} (${c.kind})` }))
}

function addCredential(row: SettingRow) {
  adding.value = (row.def.credentialKinds ?? []) as CredentialValue['kind'][]
}

// Only chosen, not saved: putting it on the node stays a deliberate "Save here".
function credentialAdded(id: string) {
  credential.value = id
  localError.value = ''
}

function toggleRule(destination: string, on: boolean) {
  rules.value = on
    ? [...rules.value, { destination, on_warning: false }]
    : rules.value.filter((r) => r.destination !== destination)
}

function setRuleSchedule(destination: string, schedule: string) {
  rules.value = rules.value.map((r) =>
    r.destination === destination ? { ...r, schedule: schedule || null } : r,
  )
}

function setWarn(destination: string, on: boolean) {
  rules.value = rules.value.map((r) =>
    r.destination === destination ? { ...r, on_warning: on } : r,
  )
}

// Pause ------------------------------------------------------------------------------------------
const pause = computed(() => props.effective.pause ?? null)
const pauseSource = computed(() =>
  pause.value ? describeSource(pause.value.source, self.value) : null,
)

async function resume() {
  const r = await form.run(() =>
    api.post(
      '/api/v1/nodes/{kind}/{id}/resume',
      { version: props.version },
      { path: { kind: props.kind, id: props.id } },
    ),
  )
  if (r) {
    emit('saved', r)
    emit('changed')
    toast.success(`Resumed ${props.name}.`)
  }
}

function openPause() {
  dialogs.open({
    type: 'pause',
    target: { kind: props.kind, id: props.id, name: props.name, version: props.version },
  })
}

const pauseText = computed(() => {
  const p = pause.value?.value
  if (!p) return 'Not paused'
  const until = p.until ? `until ${formatDateTime(p.until)}` : 'until resumed'
  return `Paused ${until}${p.reason ? ` (${p.reason})` : ''}`
})
</script>

<template>
  <section class="bg-card border-border rounded-lg border" data-testid="settings-editor">
    <header class="border-border flex items-center justify-between border-b px-4 py-2.5">
      <h2 class="font-label">Settings and inheritance</h2>
      <p class="text-muted-foreground text-[0.88rem]">A value set lower in the tree wins.</p>
    </header>
    <div class="px-4 pt-2">
      <FormError :message="form.error.value && !editing ? form.error.value.message : null" />
    </div>
    <dl class="divide-border divide-y">
      <div
        v-for="row in rows"
        :key="row.def.key"
        class="px-4 py-2.5"
        :data-testid="`setting-${row.def.key}`"
      >
        <div class="flex flex-wrap items-center gap-x-4 gap-y-1">
          <dt class="w-48 shrink-0 font-medium">{{ row.def.label }}</dt>
          <dd class="flex min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-1">
            <template v-if="editing !== row.def.key">
              <span class="font-mono" data-testid="effective-value">{{ row.effectiveText }}</span>
              <span
                class="text-[0.88rem]"
                :class="
                  row.source.tone === 'own'
                    ? 'text-foreground font-medium'
                    : 'text-muted-foreground'
                "
                data-testid="source"
              >
                <template v-if="row.source.link">
                  <RouterLink
                    :to="{ name: row.source.link.type, params: { id: row.source.link.id } }"
                    class="underline"
                  >
                    {{ row.source.text }}
                  </RouterLink>
                </template>
                <template v-else>{{ row.source.text }}</template>
              </span>
              <span v-if="row.note" class="text-muted-foreground text-[0.88rem]">{{
                row.note
              }}</span>
            </template>
            <form
              v-else
              novalidate
              class="flex min-w-0 flex-1 flex-col gap-2"
              @submit.prevent="save(row)"
            >
              <div
                v-if="row.def.type === 'seconds' || row.def.type === 'count'"
                class="flex items-center gap-2"
              >
                <AppInput
                  v-model="text"
                  type="number"
                  :min="row.def.min"
                  :max="row.def.max"
                  class="max-w-32"
                  mono
                  :aria-label="row.def.label"
                />
                <span v-if="row.def.type === 'seconds'" class="text-muted-foreground">seconds</span>
              </div>
              <div
                v-else-if="row.def.type === 'credential'"
                class="flex flex-wrap items-center gap-2"
              >
                <AppSelect
                  v-model="credential"
                  :options="credentialOptions(row)"
                  placeholder="Choose a credential"
                  :aria-label="row.def.label"
                  class="max-w-72"
                />
                <AppButton size="sm" data-testid="new-credential" @click="addCredential(row)"
                  >New credential...</AppButton
                >
              </div>
              <AppSelect
                v-else-if="row.def.type === 'schedule'"
                v-model="scheduleChoice"
                :options="scheduleOptions"
                :aria-label="row.def.label"
                class="max-w-72"
                data-testid="monitoring-schedule-select"
              />
              <fieldset v-else class="flex flex-col gap-1">
                <legend class="sr-only">Destinations</legend>
                <p v-if="catalog.destinations.length === 0" class="text-muted-foreground">
                  No notification destinations exist yet.
                  <RouterLink
                    to="/settings/destinations"
                    class="text-foreground underline underline-offset-2"
                    >Create one</RouterLink
                  >
                </p>
                <div v-for="d in catalog.destinations" :key="d.id" class="flex items-center gap-3">
                  <label class="flex items-center gap-2">
                    <input
                      type="checkbox"
                      class="accent-[var(--primary)]"
                      :checked="rules.some((r) => r.destination === d.id)"
                      @change="toggleRule(d.id, ($event.target as HTMLInputElement).checked)"
                    />
                    {{ d.name }}
                    <span class="text-muted-foreground font-mono text-[0.8rem]">{{ d.kind }}</span>
                  </label>
                  <label
                    v-if="rules.some((r) => r.destination === d.id)"
                    class="text-muted-foreground flex items-center gap-1.5"
                  >
                    <input
                      type="checkbox"
                      class="accent-[var(--primary)]"
                      :checked="rules.find((r) => r.destination === d.id)?.on_warning"
                      @change="setWarn(d.id, ($event.target as HTMLInputElement).checked)"
                    />
                    also on warning
                  </label>
                  <AppSelect
                    v-if="rules.some((r) => r.destination === d.id)"
                    :model-value="rules.find((r) => r.destination === d.id)?.schedule ?? ''"
                    :options="ruleScheduleOptions"
                    :aria-label="`When to notify ${d.name}`"
                    class="max-w-56"
                    @update:model-value="(v?: string) => setRuleSchedule(d.id, v ?? '')"
                  />
                </div>
              </fieldset>
              <p v-if="localError || form.error.value" class="text-destructive" role="alert">
                {{
                  localError ||
                  form.error.value?.fields.find((f) => f.field.endsWith(row.def.key))?.message ||
                  form.error.value?.message
                }}
              </p>
              <div class="flex gap-2">
                <AppButton
                  type="submit"
                  size="sm"
                  variant="primary"
                  :loading="form.busy.value"
                  data-testid="save-override"
                  >Save here</AppButton
                >
                <AppButton size="sm" variant="ghost" @click="cancel">Cancel</AppButton>
              </div>
            </form>
          </dd>
          <div v-if="editable(row) && editing !== row.def.key" class="flex gap-1">
            <AppButton
              size="sm"
              variant="secondary"
              :data-testid="`override-${row.def.key}`"
              @click="startEdit(row)"
            >
              {{ row.overridden ? 'Change' : 'Override' }}
            </AppButton>
            <AppButton
              v-if="row.overridden"
              size="sm"
              variant="ghost"
              :data-testid="`reset-${row.def.key}`"
              @click="reset(row)"
            >
              Reset to inherited
            </AppButton>
          </div>
        </div>
        <p v-if="editing === row.def.key" class="text-muted-foreground mt-1 text-[0.88rem]">
          {{ row.def.hint }}
        </p>
      </div>

      <WardenPolicyRow
        :id="id"
        :kind="kind"
        :name="name"
        :version="version"
        :settings="settings"
        :effective="effective"
        @saved="(r) => emit('saved', r)"
        @changed="emit('changed')"
      />

      <div class="px-4 py-2.5" data-testid="setting-pause">
        <div class="flex flex-wrap items-center gap-x-4 gap-y-1">
          <dt class="w-48 shrink-0 font-medium">Pause</dt>
          <dd class="flex min-w-0 flex-1 flex-wrap items-center gap-x-3">
            <span :style="pause ? { color: 'var(--status-paused)' } : {}" class="font-mono">{{
              pauseText
            }}</span>
            <span v-if="pauseSource" class="text-muted-foreground text-[0.88rem]">
              <RouterLink
                v-if="pauseSource.link"
                :to="{ name: pauseSource.link.type, params: { id: pauseSource.link.id } }"
                class="underline"
              >
                {{ pauseSource.text }}
              </RouterLink>
              <template v-else>{{ pauseSource.text }}</template>
            </span>
          </dd>
          <div v-if="canPause" class="flex gap-1">
            <AppButton v-if="!pause" size="sm" @click="openPause">Pause...</AppButton>
            <AppButton v-else-if="pauseSource?.tone === 'own'" size="sm" @click="resume"
              >Resume</AppButton
            >
          </div>
        </div>
      </div>
    </dl>
    <CredentialDialog
      v-if="adding"
      :kinds="adding"
      @saved="(c) => credentialAdded(c.id)"
      @close="adding = null"
    />
  </section>
</template>
