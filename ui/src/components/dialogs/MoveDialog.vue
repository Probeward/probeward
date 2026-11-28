<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api } from '@/api/client'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import { useSubmit } from '@/lib/useSubmit'
import { nodeKey, type TreeNode } from '@/lib/treeModel'
import type { Target } from '@/stores/dialogs'
import { useToastStore } from '@/stores/toast'
import { useTreeStore } from '@/stores/tree'

const props = defineProps<{ target: Target }>()
const emit = defineEmits<{ close: [] }>()

const open = ref(true)
watch(open, (v) => !v && emit('close'))

const tree = useTreeStore()
const toast = useToastStore()
const form = useSubmit()

const selfKey = nodeKey(props.target.kind, props.target.id)

// Every probe and group, labelled by its path, except the node itself and (for a group)
// anything inside it, which would make a loop.
const options = computed(() => {
  const built = tree.built
  if (!built) return []
  const out: { value: string; label: string }[] = []
  const walk = (n: TreeNode, trail: string[]) => {
    if (n.kind !== 'probe' && n.kind !== 'group') return
    if (n.key === selfKey) return
    const here = [...trail, n.name]
    out.push({ value: n.key, label: here.join(' / ') })
    for (const c of n.children) walk(c, here)
  }
  for (const r of built.roots) walk(r, [])
  return out
})

const current = computed(() => {
  const built = tree.built
  return built?.byKey.get(selfKey)?.parentKey ?? ''
})
const chosen = ref(current.value)

async function submit() {
  const [type, id] = chosen.value.split(':') as ['probe' | 'group', string]
  const path = { id: props.target.id }
  const body = { parent: { type, id }, version: props.target.version }
  const r = await form.run(() =>
    props.target.kind === 'group'
      ? api.post('/api/v1/groups/{id}/move', body, { path })
      : api.post('/api/v1/devices/{id}/move', body, { path }),
  )
  if (r) {
    toast.success(`Moved ${props.target.name}.`)
    await tree.fetch()
    tree.expand([chosen.value])
    open.value = false
  }
}
</script>

<template>
  <AppDialog v-model:open="open" :title="`Move ${target.kind} ${target.name}`" width="sm">
    <form id="move-form" class="flex flex-col gap-3" @submit.prevent="submit">
      <FormError :message="form.error.value?.message ?? null" />
      <FormField
        v-slot="{ id }"
        label="New parent"
        hint="Settings it inherits will change with its parent."
      >
        <AppSelect :id="id" v-model="chosen" :options="options" />
      </FormField>
    </form>
    <template #footer>
      <AppButton @click="open = false">Cancel</AppButton>
      <AppButton
        type="submit"
        form="move-form"
        variant="primary"
        :loading="form.busy.value"
        :disabled="chosen === current"
        >Move</AppButton
      >
    </template>
  </AppDialog>
</template>
