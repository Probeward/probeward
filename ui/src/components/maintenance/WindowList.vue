<script setup lang="ts">
import { ref } from 'vue'
import { RouterLink } from 'vue-router'
import { Pencil, Trash2, Wrench } from '@lucide/vue'
import { api } from '@/api/client'
import type { MaintenanceWindow } from '@/api/types'
import MaintenanceDialog from '@/components/dialogs/MaintenanceDialog.vue'
import AppButton from '@/components/ui/AppButton.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import { describeTiming } from '@/lib/calendar'
import { formatDateTime } from '@/lib/format'
import { useConfirmStore } from '@/stores/confirm'
import { useMaintenanceStore } from '@/stores/maintenance'
import { useTreeStore } from '@/stores/tree'
import { useToastStore } from '@/stores/toast'

defineProps<{ windows: MaintenanceWindow[]; showNode?: boolean }>()

const tree = useTreeStore()
const maintenance = useMaintenanceStore()
const confirm = useConfirmStore()
const toast = useToastStore()

// Ending and extending are controls; changing and deleting are configuration.
const mayRun = (w: MaintenanceWindow) => tree.may(w.node.type, w.node.id, 'control')
const mayChange = (w: MaintenanceWindow) => tree.may(w.node.type, w.node.id, 'configure')
const busy = ref<string | null>(null)
const editing = ref<MaintenanceWindow | null>(null)
const extendBy = ref<Record<string, string>>({})

const EXTEND = [
  { value: '15', label: '15 minutes' },
  { value: '30', label: '30 minutes' },
  { value: '60', label: '1 hour' },
  { value: '120', label: '2 hours' },
]

async function act(w: MaintenanceWindow, what: 'end' | 'extend') {
  busy.value = w.id
  try {
    if (what === 'end') {
      await api.post(
        '/api/v1/maintenance-windows/{id}/end',
        { version: w.version },
        { path: { id: w.id } },
      )
      toast.success(`Ended ${w.name}. Sensors are polled before health is decided.`)
    } else {
      const minutes = Number(extendBy.value[w.id] ?? '30')
      await api.post(
        '/api/v1/maintenance-windows/{id}/extend',
        { version: w.version, minutes },
        { path: { id: w.id } },
      )
      toast.success(`Extended ${w.name} by ${minutes} minutes.`)
    }
  } catch (e) {
    toast.fail(e)
  } finally {
    busy.value = null
    await maintenance.fetch().catch(() => undefined)
  }
}

async function remove(w: MaintenanceWindow) {
  const ok = await confirm.ask({
    title: `Delete ${w.name}?`,
    message: w.active
      ? 'The window is in force: deleting it ends it now, and sensors are polled before health is decided.'
      : 'The window is removed with all its future occurrences.',
    confirmLabel: 'Delete',
    destructive: true,
  })
  if (!ok) return
  try {
    await api.delete('/api/v1/maintenance-windows/{id}', {
      path: { id: w.id },
      query: { version: w.version },
    })
    toast.success(`Deleted ${w.name}.`)
  } catch (e) {
    toast.fail(e)
  } finally {
    await maintenance.fetch().catch(() => undefined)
  }
}
</script>

<template>
  <ul class="flex flex-col gap-2">
    <li
      v-for="w in windows"
      :key="w.id"
      class="bg-card border-border rounded-lg border p-3"
      :class="w.active ? 'border-l-status-paused border-l-4' : ''"
      data-testid="maintenance-row"
    >
      <div class="flex flex-wrap items-start gap-3">
        <Wrench
          class="mt-0.5 size-4 shrink-0"
          :style="{ color: w.active ? 'var(--status-paused)' : 'var(--muted-foreground)' }"
          aria-hidden="true"
        />
        <div class="min-w-0 flex-1">
          <p class="font-medium">
            {{ w.name }}
            <span
              v-if="w.active && w.current"
              class="ml-1 font-mono text-[0.85rem]"
              :style="{ color: 'var(--status-paused)' }"
              data-testid="maintenance-active"
              >in force until {{ formatDateTime(w.current.end) }}</span
            >
            <span v-if="w.stop_polling" class="text-muted-foreground ml-1 text-[0.85rem]"
              >polling stopped</span
            >
          </p>
          <p class="text-muted-foreground">{{ w.reason }}</p>
          <p class="text-muted-foreground font-mono text-[0.88rem]">
            {{ describeTiming(w.timing) }}
          </p>
          <p class="text-muted-foreground text-[0.88rem]">
            <template v-if="showNode">
              On
              <RouterLink
                v-if="w.node_name"
                :to="{ name: w.node.type, params: { id: w.node.id } }"
                class="text-foreground underline underline-offset-2"
                >{{ w.node.type }} {{ w.node_name }}</RouterLink
              ><template v-else>a deleted node</template>.
            </template>
            <template v-if="!w.active && w.upcoming[0]">
              Next: {{ formatDateTime(w.upcoming[0].start) }} to
              {{ formatDateTime(w.upcoming[0].end) }}.
            </template>
            <template v-else-if="!w.active">No further occurrences.</template>
            Created by {{ w.created_by_name ?? 'a deleted user' }}.
          </p>
        </div>
        <div class="flex flex-wrap items-center gap-1">
          <template v-if="w.active && mayRun(w)">
            <AppButton
              size="sm"
              :loading="busy === w.id"
              data-testid="maintenance-end"
              @click="act(w, 'end')"
              >End now</AppButton
            >
            <AppSelect
              :model-value="extendBy[w.id] ?? '30'"
              :options="EXTEND"
              :aria-label="`Extend ${w.name} by`"
              class="w-32"
              @update:model-value="(v?: string) => (extendBy = { ...extendBy, [w.id]: v ?? '30' })"
            />
            <AppButton
              size="sm"
              :loading="busy === w.id"
              data-testid="maintenance-extend"
              @click="act(w, 'extend')"
              >Extend</AppButton
            >
          </template>
          <template v-if="mayChange(w)">
            <AppButton
              size="sm"
              variant="ghost"
              :aria-label="`Edit ${w.name}`"
              @click="editing = w"
            >
              <Pencil class="size-3.5" aria-hidden="true" />
            </AppButton>
            <AppButton
              size="sm"
              variant="ghost"
              :aria-label="`Delete ${w.name}`"
              @click="remove(w)"
            >
              <Trash2 class="size-3.5" aria-hidden="true" />
            </AppButton>
          </template>
        </div>
      </div>
    </li>
  </ul>
  <MaintenanceDialog v-if="editing" :existing="editing" @close="editing = null" />
</template>
