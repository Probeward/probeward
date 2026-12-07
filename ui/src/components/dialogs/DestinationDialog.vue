<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api } from '@/api/client'
import { type Destination, type DestinationKind } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import { useSubmit } from '@/lib/useSubmit'
import { useCatalogStore } from '@/stores/catalog'
import { useToastStore } from '@/stores/toast'

// Create a notification destination, or edit one. The secret part (webhook URL, bot token) lives
// in the vault as its own credential and is never shown: editing offers to keep it or replace it.
const props = defineProps<{ existing?: Destination }>()
const emit = defineEmits<{ close: []; saved: [destination: Destination] }>()

const open = ref(true)
watch(open, (v) => !v && emit('close'))

const catalog = useCatalogStore()
const toast = useToastStore()
const form = useSubmit()

const KINDS: { value: DestinationKind; label: string }[] = [
  { value: 'email', label: 'Email' },
  { value: 'webhook', label: 'Webhook' },
  { value: 'discord', label: 'Discord' },
  { value: 'telegram', label: 'Telegram' },
  { value: 'slack', label: 'Slack' },
  { value: 'teams', label: 'Microsoft Teams' },
]

const cfg = (props.existing?.config ?? {}) as {
  to?: string[]
  subject_prefix?: string
  chat_id?: string
  signing_credential_id?: string
  group_above?: number
}
const kind = ref<DestinationKind>(props.existing?.kind ?? 'email')
const name = ref(props.existing?.name ?? '')
const enabled = ref(props.existing?.enabled ?? true)
const to = ref((cfg.to ?? []).join('\n'))
const prefix = ref(cfg.subject_prefix ?? '')
const chatId = ref(cfg.chat_id ?? '')
// Every kind but a webhook: more notifications than this at once go out as one message.
const groupAbove = ref<string | number>(cfg.group_above ?? 5)
const secret = ref('')
const replaceSecret = ref(!props.existing)
const smtpCredential = ref(props.existing?.credential_id ?? '')
// Webhooks only: an optional key the receiver checks the HMAC signature with.
const signingKey = ref('')
const hasSigning = Boolean(cfg.signing_credential_id)
const signingAction = ref<'keep' | 'replace' | 'remove'>('keep')

const smtpOptions = computed(() => [
  { value: '', label: 'Use the global SMTP login' },
  ...catalog.credentials
    .filter((c) => c.kind === 'smtp')
    .map((c) => ({ value: c.id, label: c.name })),
])

const SECRET_LABELS: Record<DestinationKind, string> = {
  webhook: 'Webhook URL',
  discord: 'Discord webhook URL',
  telegram: 'Bot token',
  slack: 'Slack webhook URL',
  teams: 'Workflow URL',
  email: '',
}
const secretLabel = computed(() => SECRET_LABELS[kind.value])
const secretHint = computed(() =>
  kind.value === 'teams'
    ? 'The URL of a Teams workflow started by "When a Teams webhook request is received". Stored encrypted. It is never shown again.'
    : 'Stored encrypted. It is never shown again.',
)
const needsSecret = computed(() => kind.value !== 'email')

async function submit() {
  const r = await form.run(async () => {
    let credentialId: string | null | undefined = undefined
    if (needsSecret.value && replaceSecret.value) {
      const c = await api.post('/api/v1/credentials', {
        name: `${name.value.trim() || kind.value} secret ${new Date().toISOString().slice(0, 19)}`,
        credential: { kind: 'secret', value: secret.value },
      })
      credentialId = c.id
      secret.value = ''
    } else if (kind.value === 'email') {
      credentialId = smtpCredential.value || null
    }
    let signingId: string | undefined = hasSigning ? cfg.signing_credential_id : undefined
    if (kind.value === 'webhook') {
      const replacing = !hasSigning || signingAction.value === 'replace'
      if (replacing && signingKey.value) {
        const c = await api.post('/api/v1/credentials', {
          name: `${name.value.trim() || 'webhook'} signing key ${new Date().toISOString().slice(0, 19)}`,
          credential: { kind: 'secret', value: signingKey.value },
        })
        signingId = c.id
        signingKey.value = ''
      } else if (signingAction.value === 'remove') {
        signingId = undefined
      }
    }
    const grouping = kind.value === 'webhook' ? {} : { group_above: Number(groupAbove.value) }
    const config =
      kind.value === 'email'
        ? {
            to: to.value.split(/[\s,;]+/).filter(Boolean),
            ...(prefix.value.trim() ? { subject_prefix: prefix.value.trim() } : {}),
            ...grouping,
          }
        : kind.value === 'telegram'
          ? { chat_id: chatId.value.trim(), ...grouping }
          : kind.value === 'webhook'
            ? signingId
              ? { signing_credential_id: signingId }
              : {}
            : grouping
    if (props.existing) {
      const fresh = await api.get('/api/v1/destinations/{id}', { path: { id: props.existing.id } })
      return api.patch(
        '/api/v1/destinations/{id}',
        {
          version: fresh.version,
          name: name.value.trim(),
          config: config,
          enabled: enabled.value,
          ...(credentialId !== undefined ? { credential_id: credentialId } : {}),
        },
        { path: { id: props.existing.id } },
      )
    }
    return api.post('/api/v1/destinations', {
      name: name.value.trim(),
      kind: kind.value,
      config: config,
      credential_id: credentialId ?? null,
      enabled: enabled.value,
    })
  })
  if (r) {
    toast.success(props.existing ? 'Destination saved.' : `Created destination ${r.name}.`)
    await Promise.all([catalog.fetchDestinations(), catalog.fetchCredentials()])
    emit('saved', r)
    open.value = false
  }
}
</script>

<template>
  <AppDialog
    v-model:open="open"
    :title="existing ? `Edit ${existing.name}` : 'Add notification destination'"
    width="md"
  >
    <form
      id="destination-form"
      class="flex flex-col gap-3"
      autocomplete="off"
      @submit.prevent="submit"
    >
      <FormError :message="form.summary.value" />
      <FormField v-slot="{ id, invalid }" label="Name" :error="form.field('name')" required>
        <AppInput :id="id" v-model="name" :invalid="invalid" placeholder="On-call email" />
      </FormField>
      <FormField v-if="!existing" v-slot="{ id }" label="Kind">
        <AppSelect :id="id" v-model="kind" :options="KINDS" />
      </FormField>

      <template v-if="kind === 'email'">
        <FormField
          v-slot="{ id, invalid }"
          label="Recipients"
          :error="form.field('to')"
          hint="One address per line, or separated by commas."
          required
        >
          <textarea
            :id="id"
            v-model="to"
            rows="3"
            class="border-input bg-background w-full rounded-md border px-2.5 py-1.5 font-mono text-[0.9rem]"
            :aria-invalid="invalid"
            placeholder="ops@example.org"
          />
        </FormField>
        <FormField
          v-slot="{ id }"
          label="Subject prefix"
          :error="form.field('subject_prefix')"
          hint="Optional, for mail filters."
        >
          <AppInput :id="id" v-model="prefix" placeholder="[Probeward]" />
        </FormField>
        <FormField
          v-slot="{ id }"
          label="SMTP login"
          hint="Mail is sent through the server set in Global settings."
        >
          <AppSelect :id="id" v-model="smtpCredential" :options="smtpOptions" />
        </FormField>
      </template>

      <FormField
        v-if="kind === 'telegram'"
        v-slot="{ id, invalid }"
        label="Chat ID"
        :error="form.field('chat_id')"
        required
      >
        <AppInput :id="id" v-model="chatId" mono :invalid="invalid" placeholder="-1001234567890" />
      </FormField>

      <FormField
        v-if="kind !== 'webhook'"
        v-slot="{ id, invalid }"
        label="Group above"
        :error="form.field('group_above')"
        hint="When more notifications than this fall due at once, they are sent as one message. 0 never groups. Webhooks are never grouped."
      >
        <AppInput
          :id="id"
          v-model="groupAbove"
          type="number"
          :min="0"
          :max="100"
          :invalid="invalid"
          data-testid="group-above"
        />
      </FormField>

      <template v-if="needsSecret">
        <div v-if="existing" class="flex items-center gap-2">
          <input
            id="replace-secret"
            v-model="replaceSecret"
            type="checkbox"
            class="accent-[var(--primary)]"
          />
          <label for="replace-secret">Replace the stored {{ secretLabel.toLowerCase() }}</label>
        </div>
        <FormField
          v-if="replaceSecret"
          v-slot="{ id, invalid }"
          :label="secretLabel"
          :error="form.field('credential_id')"
          :hint="secretHint"
          required
        >
          <AppInput
            :id="id"
            v-model="secret"
            type="password"
            mono
            autocomplete="off"
            :invalid="invalid"
          />
        </FormField>
      </template>

      <template v-if="kind === 'webhook'">
        <FormField v-if="existing && hasSigning" v-slot="{ id }" label="Signing key">
          <AppSelect
            :id="id"
            v-model="signingAction"
            :options="[
              { value: 'keep', label: 'Keep the stored signing key' },
              { value: 'replace', label: 'Replace it' },
              { value: 'remove', label: 'Stop signing' },
            ]"
          />
        </FormField>
        <FormField
          v-if="!hasSigning || signingAction === 'replace'"
          v-slot="{ id, invalid }"
          :label="hasSigning ? 'New signing key' : 'Signing key'"
          :error="form.field('signing_credential_id')"
          hint="Optional. With a key, every request carries an X-Probeward-Signature header the receiver can check. Stored encrypted."
        >
          <AppInput
            :id="id"
            v-model="signingKey"
            type="password"
            mono
            autocomplete="off"
            :invalid="invalid"
            :required="hasSigning"
          />
        </FormField>
      </template>

      <div class="flex items-center gap-2">
        <input
          id="dest-enabled"
          v-model="enabled"
          type="checkbox"
          class="accent-[var(--primary)]"
        />
        <label for="dest-enabled">Enabled</label>
      </div>
    </form>
    <template #footer>
      <AppButton @click="open = false">Cancel</AppButton>
      <AppButton type="submit" form="destination-form" variant="primary" :loading="form.busy.value">
        {{ existing ? 'Save' : 'Add destination' }}
      </AppButton>
    </template>
  </AppDialog>
</template>
