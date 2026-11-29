<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api } from '@/api/client'
import type { GlobalSettings } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { useSubmit } from '@/lib/useSubmit'
import { useCatalogStore } from '@/stores/catalog'
import { useSessionStore } from '@/stores/session'
import { useSystemStore } from '@/stores/system'
import { useToastStore } from '@/stores/toast'

// Kept out of the template: a double slash inside an attribute confuses the type checker.
const HEARTBEAT_EXAMPLE = 'https://heartbeat.example.org/ping/your-token'
const URL_EXAMPLE = 'https://probeward.example.org'

const system = useSystemStore()
const session = useSessionStore()
const catalog = useCatalogStore()
const toast = useToastStore()
const canEdit = computed(() => session.can('admin'))

const retention = useSubmit()
const publicUrl = useSubmit()
const heartbeat = useSubmit()
const smtp = useSubmit()

const raw = ref('')
const rollup5m = ref('')
const rollup1h = ref('')
const timeline = ref('')
const audit = ref('')
const url = ref('')
const hbUrl = ref('')
const hbInterval = ref('60')
const smtpHost = ref('')
const smtpPort = ref('587')
const smtpFrom = ref('')
const smtpTls = ref<'none' | 'start_tls' | 'implicit'>('start_tls')
const smtpCredential = ref('')

function fill(s: GlobalSettings) {
  raw.value = String(s.raw_retention_days)
  rollup5m.value = String(s.rollup_5m_retention_days)
  rollup1h.value = String(s.rollup_1h_retention_days)
  timeline.value = String(s.timeline_retention_days)
  audit.value = String(s.audit_retention_days)
  url.value = s.public_url ?? ''
  hbUrl.value = s.heartbeat?.url ?? ''
  hbInterval.value = String(s.heartbeat?.interval_secs ?? 60)
  smtpHost.value = s.smtp?.host ?? ''
  smtpPort.value = String(s.smtp?.port ?? 587)
  smtpFrom.value = s.smtp?.from ?? ''
  smtpTls.value = s.smtp?.tls ?? 'start_tls'
  smtpCredential.value = s.smtp?.credential_id ?? ''
}

watch(
  () => system.settings,
  (s) => s && fill(s),
  { immediate: true },
)
if (!system.settings) void system.fetchSettings()
void catalog.fetchCredentials().catch(() => undefined)

async function patch(
  form: ReturnType<typeof useSubmit>,
  body: Parameters<typeof api.patch<'/api/v1/settings'>>[1],
  done: string,
) {
  const r = await form.run(() => api.patch('/api/v1/settings', body))
  if (r) {
    system.settings = r
    fill(r)
    void system.fetchStatus()
    toast.success(done)
  }
}

const saveRetention = () =>
  patch(
    retention,
    {
      raw_retention_days: Number(raw.value),
      rollup_5m_retention_days: Number(rollup5m.value),
      rollup_1h_retention_days: Number(rollup1h.value),
      timeline_retention_days: Number(timeline.value),
      audit_retention_days: Number(audit.value),
    },
    'Retention saved.',
  )
const saveUrl = () =>
  patch(publicUrl, { public_url: url.value.trim() || null }, 'Public URL saved.')
const saveHeartbeat = () =>
  patch(
    heartbeat,
    {
      heartbeat: hbUrl.value.trim()
        ? { url: hbUrl.value.trim(), interval_secs: Number(hbInterval.value) }
        : null,
    },
    hbUrl.value.trim() ? 'Heartbeat saved.' : 'Heartbeat removed.',
  )
const restoreWarning = () =>
  patch(heartbeat, { heartbeat_warning_dismissed: false }, 'Heartbeat warning restored.')
const saveSmtp = () =>
  patch(
    smtp,
    {
      smtp: smtpHost.value.trim()
        ? {
            host: smtpHost.value.trim(),
            port: Number(smtpPort.value),
            from: smtpFrom.value.trim(),
            tls: smtpTls.value,
            credential_id: smtpCredential.value || null,
          }
        : null,
    },
    smtpHost.value.trim() ? 'Email settings saved.' : 'Email settings removed.',
  )

const smtpCredentials = computed(() => [
  { value: '', label: 'No login' },
  ...catalog.credentials
    .filter((c) => c.kind === 'smtp')
    .map((c) => ({ value: c.id, label: c.name })),
])
const heartbeatHint = computed(() =>
  !canEdit.value && system.settings?.heartbeat
    ? 'Only the host is shown to non-administrators.'
    : 'An http or https address. Leave empty to turn the heartbeat off.',
)
const publicUrlHint = computed(() => `In use now: ${system.settings?.effective_public_url ?? ''}`)
</script>

<template>
  <StateBlock v-if="!system.settings && !system.error" state="loading" />
  <StateBlock
    v-else-if="!system.settings"
    state="error"
    :message="system.error?.message"
    @retry="system.fetchSettings()"
  />
  <div v-else class="flex flex-col gap-4">
    <p v-if="!canEdit" class="text-muted-foreground">
      Only administrators can change global settings.
    </p>

    <section class="bg-card border-border rounded-lg border p-4" data-testid="heartbeat-section">
      <h2 class="font-label mb-1">Heartbeat (watching the watcher)</h2>
      <p class="text-muted-foreground mb-3 max-w-prose">
        Probeward requests this URL at a fixed interval, but only while its scheduler, database and
        notification pipeline are healthy. Point it at any service that alerts when an expected
        request stops. A silent heartbeat means Probeward cannot be trusted right now.
      </p>
      <form class="flex max-w-xl flex-col gap-3" @submit.prevent="saveHeartbeat">
        <FormError :message="heartbeat.summary.value" />
        <FormField
          v-slot="{ id, invalid }"
          label="Heartbeat URL"
          :error="heartbeat.field('url')"
          :hint="heartbeatHint"
        >
          <AppInput
            :id="id"
            v-model="hbUrl"
            mono
            :invalid="invalid"
            :disabled="!canEdit"
            :placeholder="HEARTBEAT_EXAMPLE"
            data-testid="heartbeat-url"
          />
        </FormField>
        <FormField
          v-slot="{ id, invalid }"
          label="Interval (seconds)"
          :error="heartbeat.field('interval_secs')"
        >
          <AppInput
            :id="id"
            v-model="hbInterval"
            type="number"
            :min="10"
            mono
            :invalid="invalid"
            :disabled="!canEdit"
            class="max-w-32"
          />
        </FormField>
        <div v-if="canEdit">
          <AppButton
            type="submit"
            variant="primary"
            :loading="heartbeat.busy.value"
            data-testid="save-heartbeat"
            >Save heartbeat</AppButton
          >
        </div>
      </form>
      <div
        v-if="system.settings.heartbeat_warning_dismissed"
        class="mt-3 flex flex-wrap items-center gap-2"
      >
        <span class="text-muted-foreground">The warning about a missing heartbeat is hidden.</span>
        <AppButton
          v-if="canEdit"
          size="sm"
          :loading="heartbeat.busy.value"
          data-testid="restore-heartbeat-warning"
          @click="restoreWarning"
          >Show it again</AppButton
        >
      </div>
    </section>

    <section class="bg-card border-border rounded-lg border p-4">
      <h2 class="font-label mb-3">Email (SMTP)</h2>
      <form class="grid max-w-xl gap-3 sm:grid-cols-2" @submit.prevent="saveSmtp">
        <div class="sm:col-span-2"><FormError :message="smtp.summary.value" /></div>
        <FormField
          v-slot="{ id, invalid }"
          label="Host"
          :error="smtp.field('host')"
          hint="Leave empty to turn email off."
        >
          <AppInput
            :id="id"
            v-model="smtpHost"
            mono
            :invalid="invalid"
            :disabled="!canEdit"
            placeholder="smtp.example.org"
          />
        </FormField>
        <FormField v-slot="{ id, invalid }" label="Port" :error="smtp.field('port')">
          <AppInput
            :id="id"
            v-model="smtpPort"
            type="number"
            mono
            :invalid="invalid"
            :disabled="!canEdit"
          />
        </FormField>
        <FormField v-slot="{ id, invalid }" label="From address" :error="smtp.field('from')">
          <AppInput
            :id="id"
            v-model="smtpFrom"
            mono
            :invalid="invalid"
            :disabled="!canEdit"
            placeholder="probeward@example.org"
          />
        </FormField>
        <FormField v-slot="{ id }" label="Encryption">
          <AppSelect
            :id="id"
            v-model="smtpTls"
            :disabled="!canEdit"
            :options="[
              { value: 'start_tls', label: 'STARTTLS' },
              { value: 'implicit', label: 'TLS from the start' },
              { value: 'none', label: 'None' },
            ]"
          />
        </FormField>
        <FormField v-slot="{ id }" label="Login" hint="An SMTP login credential from Credentials.">
          <AppSelect
            :id="id"
            v-model="smtpCredential"
            :disabled="!canEdit"
            :options="smtpCredentials"
          />
        </FormField>
        <div v-if="canEdit" class="sm:col-span-2">
          <AppButton type="submit" variant="primary" :loading="smtp.busy.value"
            >Save email settings</AppButton
          >
        </div>
      </form>
    </section>

    <section class="bg-card border-border rounded-lg border p-4">
      <h2 class="font-label mb-3">Public URL</h2>
      <form class="flex max-w-xl flex-col gap-3" @submit.prevent="saveUrl">
        <FormError :message="publicUrl.summary.value" />
        <FormField
          v-slot="{ id, invalid }"
          label="Address used in notification links"
          :error="publicUrl.field('public_url')"
          :hint="publicUrlHint"
        >
          <AppInput
            :id="id"
            v-model="url"
            mono
            :invalid="invalid"
            :disabled="!canEdit"
            :placeholder="URL_EXAMPLE"
          />
        </FormField>
        <div v-if="canEdit">
          <AppButton type="submit" variant="primary" :loading="publicUrl.busy.value"
            >Save public URL</AppButton
          >
        </div>
      </form>
    </section>

    <section class="bg-card border-border rounded-lg border p-4">
      <h2 class="font-label mb-3">Retention</h2>
      <form class="grid max-w-xl gap-3 sm:grid-cols-3" @submit.prevent="saveRetention">
        <div class="sm:col-span-3"><FormError :message="retention.summary.value" /></div>
        <FormField
          v-slot="{ id, invalid }"
          label="Raw scans (days)"
          :error="retention.field('raw_retention_days')"
        >
          <AppInput
            :id="id"
            v-model="raw"
            type="number"
            :min="1"
            mono
            :invalid="invalid"
            :disabled="!canEdit"
          />
        </FormField>
        <FormField
          v-slot="{ id, invalid }"
          label="5-minute rollups (days)"
          :error="retention.field('rollup_5m_retention_days')"
        >
          <AppInput
            :id="id"
            v-model="rollup5m"
            type="number"
            :min="1"
            mono
            :invalid="invalid"
            :disabled="!canEdit"
          />
        </FormField>
        <FormField
          v-slot="{ id, invalid }"
          label="Hourly rollups (days)"
          :error="retention.field('rollup_1h_retention_days')"
        >
          <AppInput
            :id="id"
            v-model="rollup1h"
            type="number"
            :min="1"
            mono
            :invalid="invalid"
            :disabled="!canEdit"
          />
        </FormField>
        <FormField
          v-slot="{ id, invalid }"
          label="Timeline (days)"
          :error="retention.field('timeline_retention_days')"
        >
          <AppInput
            :id="id"
            v-model="timeline"
            type="number"
            :min="1"
            mono
            :invalid="invalid"
            :disabled="!canEdit"
          />
        </FormField>
        <FormField
          v-slot="{ id, invalid }"
          label="Audit log (days)"
          :error="retention.field('audit_retention_days')"
        >
          <AppInput
            :id="id"
            v-model="audit"
            type="number"
            :min="1"
            mono
            :invalid="invalid"
            :disabled="!canEdit"
          />
        </FormField>
        <div v-if="canEdit" class="sm:col-span-3">
          <AppButton type="submit" variant="primary" :loading="retention.busy.value"
            >Save retention</AppButton
          >
        </div>
      </form>
    </section>
  </div>
</template>
