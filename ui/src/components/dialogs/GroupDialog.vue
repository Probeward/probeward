<script setup lang="ts">
import { ref, watch } from 'vue'
import { api } from '@/api/client'
import type { ParentRef } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import AppInput from '@/components/ui/AppInput.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import { useSubmit } from '@/lib/useSubmit'
import { useToastStore } from '@/stores/toast'
import { useTreeStore } from '@/stores/tree'
import { nodeKey } from '@/lib/treeModel'

// Creates a group under `parent`, or renames the group `edit`.
const props = defineProps<{
  parent?: ParentRef
  edit?: { id: string; name: string; version: number }
}>()
const emit = defineEmits<{ close: [] }>()

const open = ref(true)
watch(open, (v) => !v && emit('close'))

const form = useSubmit()
const toast = useToastStore()
const tree = useTreeStore()
const name = ref(props.edit?.name ?? '')

async function submit() {
  const r = await form.run(async () => {
    if (props.edit) {
      const fresh = await api.get('/api/v1/groups/{id}', { path: { id: props.edit.id } })
      return api.patch(
        '/api/v1/groups/{id}',
        { name: name.value.trim(), version: fresh.group.version },
        { path: { id: props.edit.id } },
      )
    }
    return api.post('/api/v1/groups', {
      name: name.value.trim(),
      parent: props.parent as ParentRef,
    })
  })
  if (r) {
    toast.success(props.edit ? 'Group renamed.' : `Created group ${r.name}.`)
    await tree.fetch()
    if (props.parent) tree.expand([nodeKey(props.parent.type, props.parent.id)])
    open.value = false
  }
}
</script>

<template>
  <AppDialog v-model:open="open" :title="edit ? 'Rename group' : 'Add group'" width="sm">
    <form id="group-form" class="flex flex-col gap-3" @submit.prevent="submit">
      <FormError :message="form.summary.value" />
      <FormField v-slot="{ id, invalid }" label="Name" :error="form.field('name')" required>
        <AppInput :id="id" v-model="name" :invalid="invalid" placeholder="Servers" />
      </FormField>
    </form>
    <template #footer>
      <AppButton @click="open = false">Cancel</AppButton>
      <AppButton type="submit" form="group-form" variant="primary" :loading="form.busy.value">
        {{ edit ? 'Save' : 'Add group' }}
      </AppButton>
    </template>
  </AppDialog>
</template>
