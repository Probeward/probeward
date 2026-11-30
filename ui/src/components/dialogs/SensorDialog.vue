<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '@/api/client'
import type { PushTokenIssued } from '@/api/types'
import PushUrlPanel from '@/components/forms/PushUrlPanel.vue'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import DerivedParamsForm from '@/components/forms/DerivedParamsForm.vue'
import ParamsForm from '@/components/forms/ParamsForm.vue'
import { isDerivedKind } from '@/lib/derivedParams'
import { credentialNote as credentialNoteFor } from '@/lib/inherit'
import { buildParams, fieldsFromSchema, type FormValues } from '@/lib/schemaForm'
import { useSubmit } from '@/lib/useSubmit'
import { nodeKey } from '@/lib/treeModel'
import { useCatalogStore } from '@/stores/catalog'
import { useToastStore } from '@/stores/toast'
import { useTreeStore } from '@/stores/tree'

const props = defineProps<{ deviceId: string; deviceName: string }>()
const emit = defineEmits<{ close: [] }>()

const open = ref(true)
watch(open, (v) => !v && emit('close'))

const catalog = useCatalogStore()
const toast = useToastStore()
const tree = useTreeStore()
const router = useRouter()
const form = useSubmit()

const kind = ref('')
const name = ref('')
const values = ref<FormValues>({})
const localErrors = ref<Record<string, string>>({})
// A push sensor's URL, issued right after it is created, shown once.
const issued = ref<{ sensorId: string; token: PushTokenIssued } | null>(null)

const options = computed(() => catalog.kinds.map((k) => ({ value: k.kind, label: k.display_name })))
const info = computed(() => catalog.kindByName.get(kind.value))
const fields = computed(() => fieldsFromSchema(info.value?.params_schema))
// A combined sensor and a business process choose their sources from the tree.
const derived = computed(() => isDerivedKind(kind.value))
const derivedForm = ref<InstanceType<typeof DerivedParamsForm> | null>(null)
const serverFieldErrors = computed(() =>
  Object.fromEntries(
    (form.error.value?.fields ?? [])
      .filter((f) => f.field.startsWith('params.'))
      .map((f) => [f.field.slice('params.'.length), f.message]),
  ),
)

watch(kind, (k) => {
  const i = catalog.kindByName.get(k)
  if (i && (!name.value || catalog.kinds.some((x) => x.display_name === name.value)))
    name.value = i.display_name
})
watch(
  () => catalog.kinds,
  (ks) => {
    if (!kind.value && ks[0]) kind.value = ks[0].kind
  },
  { immediate: true },
)

const credentialNote = computed(() => {
  const c = info.value?.credential
  if (!c || c.source.startsWith('params.')) return null
  return c.required ? credentialNoteFor(c.source) : null
})

async function submit() {
  const built = derived.value
    ? (derivedForm.value?.build() ?? { params: {}, errors: { sources: 'Not ready.' } })
    : buildParams(fields.value, values.value)
  localErrors.value = built.errors
  if (Object.keys(built.errors).length) return
  const r = await form.run(() =>
    api.post('/api/v1/sensors', {
      device_id: props.deviceId,
      kind: kind.value,
      name: name.value.trim(),
      params: built.params,
    }),
  )
  if (r) {
    toast.success(`Created sensor ${r.name}.`)
    await tree.fetch()
    tree.expand([nodeKey('device', props.deviceId)])
    if (r.kind === 'http_push') {
      try {
        const token = await api.post('/api/v1/sensors/{id}/push-token', undefined, {
          path: { id: r.id },
        })
        issued.value = { sensorId: r.id, token }
        return
      } catch (e) {
        // The sensor exists; its page has the button to create the URL again.
        toast.fail(e)
      }
    }
    open.value = false
    void router.push({ name: 'sensor', params: { id: r.id } })
  }
}

function done() {
  const id = issued.value?.sensorId
  open.value = false
  if (id) void router.push({ name: 'sensor', params: { id } })
}
</script>

<template>
  <AppDialog
    v-model:open="open"
    :title="issued ? 'Push URL' : `Add sensor to ${deviceName}`"
    :width="issued || derived ? 'lg' : 'md'"
  >
    <PushUrlPanel v-if="issued" :url="issued.token.url" />
    <form v-else id="sensor-form" class="flex flex-col gap-3" @submit.prevent="submit">
      <FormError :message="form.summary.value" />
      <FormField v-slot="{ id }" label="Kind" required>
        <AppSelect :id="id" v-model="kind" :options="options" />
      </FormField>
      <p v-if="info" class="text-muted-foreground">{{ info.description }}</p>
      <FormField v-slot="{ id, invalid }" label="Name" :error="form.field('name')" required>
        <AppInput :id="id" v-model="name" :invalid="invalid" />
      </FormField>
      <p
        v-if="credentialNote"
        class="text-muted-foreground border-border rounded-md border border-dashed p-2"
      >
        {{ credentialNote }}
      </p>
      <DerivedParamsForm
        v-if="info && derived"
        ref="derivedForm"
        :key="kind"
        :kind="kind"
        :server-errors="serverFieldErrors"
      />
      <ParamsForm
        v-else-if="info"
        v-model="values"
        :schema="info.params_schema"
        :errors="{
          ...Object.fromEntries(fields.map((f) => [f.key, form.field(`params.${f.key}`)])),
          ...localErrors,
        }"
        :credential-kinds="info.credential?.kinds"
      />
    </form>
    <template #footer>
      <AppButton v-if="issued" variant="primary" data-testid="push-done" @click="done"
        >Done</AppButton
      >
      <template v-else>
        <AppButton @click="open = false">Cancel</AppButton>
        <AppButton type="submit" form="sensor-form" variant="primary" :loading="form.busy.value"
          >Add sensor</AppButton
        >
      </template>
    </template>
  </AppDialog>
</template>
