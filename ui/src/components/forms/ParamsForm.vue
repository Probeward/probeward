<script setup lang="ts">
import { computed, watch } from 'vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import AppSwitch from '@/components/ui/AppSwitch.vue'
import FormField from '@/components/ui/FormField.vue'
import { fieldsFromSchema, initialValues, type FormValues } from '@/lib/schemaForm'
import { useCatalogStore } from '@/stores/catalog'

// The parameter form of a sensor kind, generated from the JSON Schema the kind publishes.
const props = defineProps<{
  schema: unknown
  params?: Record<string, unknown>
  errors?: Record<string, string | undefined>
  /** Which credential kinds a `uuid` field accepts (the kind's own credential requirement). */
  credentialKinds?: string[]
}>()
const values = defineModel<FormValues>({ required: true })

const catalog = useCatalogStore()
const fields = computed(() => fieldsFromSchema(props.schema))

watch(
  () => [props.schema, props.params] as const,
  () => {
    values.value = initialValues(fields.value, props.params ?? {})
  },
  { immediate: true },
)

const credentialOptions = computed(() =>
  catalog.credentials
    .filter((c) => !props.credentialKinds?.length || props.credentialKinds.includes(c.kind))
    .map((c) => ({ value: c.id, label: `${c.name} (${c.kind})` })),
)

function setText(key: string, v: string | number | undefined) {
  values.value = { ...values.value, [key]: String(v ?? '') }
}
function setBool(key: string, v: boolean) {
  values.value = { ...values.value, [key]: v }
}
</script>

<template>
  <div class="flex flex-col gap-3">
    <p v-if="fields.length === 0" class="text-muted-foreground">This sensor has no parameters.</p>
    <FormField
      v-for="f in fields"
      :key="f.key"
      v-slot="{ id, invalid, describedby }"
      :label="f.label"
      :hint="f.description"
      :error="errors?.[f.key]"
      :required="f.required"
    >
      <AppSwitch
        v-if="f.kind === 'boolean'"
        :id="id"
        :model-value="Boolean(values[f.key])"
        :aria-label="f.label"
        @update:model-value="setBool(f.key, $event)"
      />
      <AppSelect
        v-else-if="f.kind === 'select'"
        :id="id"
        :model-value="String(values[f.key] ?? '')"
        :options="(f.options ?? []).map((o) => ({ value: o, label: o }))"
        :invalid="invalid"
        @update:model-value="setText(f.key, $event)"
      />
      <AppSelect
        v-else-if="f.kind === 'uuid'"
        :id="id"
        :model-value="String(values[f.key] ?? '')"
        :options="[{ value: '', label: 'None' }, ...credentialOptions]"
        :invalid="invalid"
        @update:model-value="setText(f.key, $event)"
      />
      <textarea
        v-else-if="f.kind === 'json'"
        :id="id"
        :value="String(values[f.key] ?? '')"
        :aria-invalid="invalid || undefined"
        :aria-describedby="describedby"
        rows="8"
        spellcheck="false"
        placeholder="[ { ... } ]"
        class="border-input bg-background placeholder:text-muted-foreground aria-invalid:border-destructive w-full min-w-0 rounded-md border px-2.5 py-1.5 font-mono text-[0.92rem] transition-colors"
        @input="setText(f.key, ($event.target as HTMLTextAreaElement).value)"
      />
      <AppInput
        v-else
        :id="id"
        :model-value="String(values[f.key] ?? '')"
        :type="f.kind === 'integer' || f.kind === 'number' ? 'number' : 'text'"
        :min="f.min"
        :max="f.max"
        :invalid="invalid"
        :aria-describedby="describedby"
        :mono="f.kind !== 'text'"
        :placeholder="f.default !== undefined ? String(f.default) : ''"
        @update:model-value="setText(f.key, $event)"
      />
    </FormField>
  </div>
</template>
