<script setup lang="ts">
import { ref, watch } from 'vue'
import { api } from '@/api/client'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import AppInput from '@/components/ui/AppInput.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import { PAUSE_PRESETS, rememberVersion, versionFor } from '@/lib/nodeActions'
import { useSubmit } from '@/lib/useSubmit'
import type { Target } from '@/stores/dialogs'
import { useToastStore } from '@/stores/toast'
import { useTreeStore } from '@/stores/tree'

const props = defineProps<{ target: Target }>()
const emit = defineEmits<{ close: [] }>()

const open = ref(true)
watch(open, (v) => !v && emit('close'))

const form = useSubmit()
const toast = useToastStore()
const tree = useTreeStore()

// 'custom' lets the user type minutes; otherwise the preset's minutes (null = until resumed).
const choice = ref<string>('60')
const custom = ref('30')
const reason = ref('')

const options = [
  ...PAUSE_PRESETS.map((p) => ({
    value: p.minutes === null ? 'forever' : String(p.minutes),
    label: p.label,
  })),
  { value: 'custom', label: 'Custom' },
]

async function submit() {
  let minutes: number | null = null
  if (choice.value === 'custom') {
    const n = Number(custom.value)
    if (!Number.isInteger(n) || n < 1) {
      form.error.value = null
      customError.value = 'Enter a whole number of minutes, at least 1.'
      return
    }
    minutes = n
  } else if (choice.value !== 'forever') {
    minutes = Number(choice.value)
  }
  customError.value = ''
  const r = await form.run(() =>
    api.post(
      '/api/v1/nodes/{kind}/{id}/pause',
      {
        version: versionFor(props.target),
        duration_minutes: minutes,
        reason: reason.value.trim() || null,
      },
      { path: { kind: props.target.kind, id: props.target.id } },
    ),
  )
  if (r) {
    rememberVersion(props.target.kind, props.target.id, r.version)
    toast.success(`Paused ${props.target.name}.`)
    await tree.fetch()
    open.value = false
  }
}
const customError = ref('')
</script>

<template>
  <AppDialog
    v-model:open="open"
    :title="`Pause ${target.kind} ${target.name}`"
    description="Polling and notifications stop for everything below it. When the pause ends, sensors are polled again before health is decided."
    width="sm"
  >
    <form id="pause-form" class="flex flex-col gap-3" @submit.prevent="submit">
      <FormError :message="form.error.value?.message ?? null" />
      <fieldset class="flex flex-col gap-1.5">
        <legend class="mb-1 font-medium">For how long</legend>
        <label v-for="o in options" :key="o.value" class="flex items-center gap-2">
          <input
            v-model="choice"
            type="radio"
            name="pause-for"
            :value="o.value"
            class="accent-[var(--primary)]"
          />
          {{ o.label }}
        </label>
      </fieldset>
      <FormField
        v-if="choice === 'custom'"
        v-slot="{ id, invalid }"
        label="Minutes"
        :error="customError"
      >
        <AppInput :id="id" v-model="custom" type="number" :min="1" :invalid="invalid" />
      </FormField>
      <FormField v-slot="{ id }" label="Reason" hint="Shown in the timeline. Optional.">
        <AppInput :id="id" v-model="reason" placeholder="Firmware upgrade" />
      </FormField>
    </form>
    <template #footer>
      <AppButton @click="open = false">Cancel</AppButton>
      <AppButton type="submit" form="pause-form" variant="primary" :loading="form.busy.value"
        >Pause</AppButton
      >
    </template>
  </AppDialog>
</template>
