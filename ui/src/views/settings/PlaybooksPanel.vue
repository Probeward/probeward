<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { Pencil, Plus, Trash2 } from '@lucide/vue'
import { api, ApiError } from '@/api/client'
import type { StoredPlaybook } from '@/api/types'
import PlaybookDialog from '@/components/dialogs/PlaybookDialog.vue'
import AppButton from '@/components/ui/AppButton.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { formatDateTime } from '@/lib/format'
import { useConfirmStore } from '@/stores/confirm'
import { useToastStore } from '@/stores/toast'

const confirm = useConfirmStore()
const toast = useToastStore()

const playbooks = ref<StoredPlaybook[]>([])
const loading = ref(true)
const error = ref<ApiError | null>(null)
const dialog = ref<{ existing?: StoredPlaybook } | null>(null)

async function load() {
  try {
    playbooks.value = await api.get('/api/v1/playbooks')
    error.value = null
  } catch (e) {
    error.value = e instanceof ApiError ? e : null
  } finally {
    loading.value = false
  }
}
onMounted(load)

async function remove(p: StoredPlaybook) {
  const ok = await confirm.ask({
    title: `Delete ${p.playbook.name}?`,
    message: 'Sessions already created keep their copy of it.',
    confirmLabel: 'Delete',
    destructive: true,
  })
  if (!ok) return
  try {
    await api.delete('/api/v1/playbooks/{id}', {
      path: { id: p.id },
      query: { version: p.version },
    })
    toast.success(`Deleted ${p.playbook.name}.`)
  } catch (e) {
    if (e instanceof ApiError && e.code === 'in_use' && e.detail?.usage?.length) {
      await confirm.ask({
        title: `${p.playbook.name} is still in use`,
        message: 'Change the Warden policy of these first, then delete the playbook:',
        details: e.detail.usage.map((u) => `${u.object_type} ${u.name}`),
        confirmLabel: 'Understood',
      })
    } else {
      toast.fail(e)
    }
  }
  await load()
}

function counts(p: StoredPlaybook): string {
  const hosts = p.playbook.hosts?.length ?? 0
  const actions = p.playbook.actions?.length ?? 0
  return `${hosts} ${hosts === 1 ? 'host' : 'hosts'}, ${actions} ${actions === 1 ? 'action' : 'actions'}`
}
</script>

<template>
  <section class="flex flex-col gap-3">
    <div class="flex items-start justify-between gap-4">
      <p class="max-w-prose text-muted-foreground">
        A playbook says what a service consists of and what a Warden may do to it: the hosts, the
        logs worth reading, and the actions it may propose or run. Name it in the Warden policy of a
        probe, group, device or sensor. Without a playbook a Warden can only report.
      </p>
      <AppButton variant="primary" data-testid="add-playbook" @click="dialog = {}">
        <Plus class="size-3.5" aria-hidden="true" /> Add playbook
      </AppButton>
    </div>

    <StateBlock v-if="loading" state="loading" />
    <StateBlock v-else-if="error" state="error" :message="error.message" @retry="load" />
    <StateBlock
      v-else-if="playbooks.length === 0"
      state="empty"
      message="No playbooks yet. A policy in report mode needs none."
    />
    <div v-else class="bg-card border-border overflow-x-auto rounded-lg border">
      <table class="w-full min-w-[36rem] text-left" data-testid="playbooks-table">
        <thead>
          <tr class="text-muted-foreground border-border border-b">
            <th class="font-label px-4 py-2 font-normal">Name</th>
            <th class="font-label px-2 py-2 font-normal">Contents</th>
            <th class="font-label px-2 py-2 font-normal">Updated</th>
            <th class="px-2 py-2" />
          </tr>
        </thead>
        <tbody class="divide-border divide-y">
          <tr v-for="p in playbooks" :key="p.id" data-testid="playbook-row">
            <td class="px-4 py-2 font-medium">{{ p.playbook.name }}</td>
            <td class="px-2 py-2">{{ counts(p) }}</td>
            <td class="text-muted-foreground px-2 py-2 font-mono text-[0.85rem]">
              {{ formatDateTime(p.updated_at) }}
            </td>
            <td class="px-2 py-2 text-right whitespace-nowrap">
              <AppButton
                size="sm"
                variant="ghost"
                :aria-label="`Edit ${p.playbook.name}`"
                @click="dialog = { existing: p }"
              >
                <Pencil class="size-3.5" aria-hidden="true" /> Edit
              </AppButton>
              <AppButton
                size="sm"
                variant="ghost"
                :aria-label="`Delete ${p.playbook.name}`"
                @click="remove(p)"
              >
                <Trash2 class="size-3.5" aria-hidden="true" />
              </AppButton>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <PlaybookDialog
      v-if="dialog"
      :existing="dialog.existing"
      @saved="load"
      @close="dialog = null"
    />
  </section>
</template>
