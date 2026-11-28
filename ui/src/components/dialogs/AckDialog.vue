<script setup lang="ts">
import { ref, watch } from 'vue'
import { api } from '@/api/client'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import { useSubmit } from '@/lib/useSubmit'
import { useAlarmsStore } from '@/stores/alarms'
import { useToastStore } from '@/stores/toast'

const props = defineProps<{ sensorId?: string; incidentId?: string; label: string }>()
const emit = defineEmits<{ close: [] }>()

const open = ref(true)
watch(open, (v) => !v && emit('close'))

const form = useSubmit()
const toast = useToastStore()
const alarms = useAlarmsStore()
const note = ref('')

async function submit() {
  const body = { note: note.value.trim() || null }
  const r = await form.run(() =>
    props.incidentId
      ? api.post('/api/v1/incidents/{id}/acknowledge', body, { path: { id: props.incidentId } })
      : api.post('/api/v1/sensors/{id}/acknowledge', body, { path: { id: props.sensorId ?? '' } }),
  )
  if (r) {
    toast.success(`Acknowledged ${props.label}.`)
    void alarms.fetchOpen()
    open.value = false
  }
}
</script>

<template>
  <AppDialog
    v-model:open="open"
    :title="`Acknowledge ${label}`"
    description="You become the owner of the incident and repeat notifications stop."
    width="sm"
  >
    <form id="ack-form" class="flex flex-col gap-3" @submit.prevent="submit">
      <FormError :message="form.error.value?.message ?? null" />
      <FormField v-slot="{ id }" label="Note" hint="Optional. Visible on the incident.">
        <textarea
          :id="id"
          v-model="note"
          rows="3"
          class="border-input bg-background w-full rounded-md border px-2.5 py-1.5"
          placeholder="Looking into it"
        />
      </FormField>
    </form>
    <template #footer>
      <AppButton @click="open = false">Cancel</AppButton>
      <AppButton type="submit" form="ack-form" variant="primary" :loading="form.busy.value"
        >Acknowledge</AppButton
      >
    </template>
  </AppDialog>
</template>
