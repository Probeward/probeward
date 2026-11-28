<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { CalendarClock, Pencil, Plus, Trash2 } from '@lucide/vue'
import { api, ApiError } from '@/api/client'
import type { Schedule } from '@/api/types'
import ScheduleDialog from '@/components/dialogs/ScheduleDialog.vue'
import AppButton from '@/components/ui/AppButton.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { describeSpec } from '@/lib/calendar'
import { formatDateTime } from '@/lib/format'
import { useCatalogStore } from '@/stores/catalog'
import { useConfirmStore } from '@/stores/confirm'
import { useSessionStore } from '@/stores/session'
import { useToastStore } from '@/stores/toast'

const catalog = useCatalogStore()
const session = useSessionStore()
const confirm = useConfirmStore()
const toast = useToastStore()

const loading = ref(true)
const error = ref<ApiError | null>(null)
const dialog = ref<{ existing?: Schedule } | null>(null)
// A schedule changes monitoring for every node that names it, so only admins edit them.
const canEdit = computed(() => session.can('admin'))

async function load() {
  try {
    await catalog.fetchSchedules()
    error.value = null
  } catch (e) {
    error.value = e instanceof ApiError ? e : null
  } finally {
    loading.value = false
  }
}
onMounted(load)

function usedBy(s: Schedule): string {
  if (s.used_by.length === 0) return 'Not used yet'
  return (
    'Used by ' +
    s.used_by
      .map((u) => {
        const how = [u.monitoring ? 'monitoring' : '', u.notification ? 'notifications' : '']
          .filter(Boolean)
          .join(' and ')
        return `${u.node.type} ${u.name} (${how})`
      })
      .join(', ')
  )
}

async function remove(s: Schedule) {
  const ok = await confirm.ask({
    title: `Delete ${s.name}?`,
    message: 'The schedule is removed for good.',
    confirmLabel: 'Delete',
    destructive: true,
  })
  if (!ok) return
  try {
    await api.delete('/api/v1/schedules/{id}', {
      path: { id: s.id },
      query: { version: s.version },
    })
    toast.success(`Deleted ${s.name}.`)
    await load()
  } catch (e) {
    if (e instanceof ApiError && e.detail?.usage?.length) {
      await confirm.ask({
        title: `${s.name} is still in use`,
        message: 'Change the settings of these first:',
        details: e.detail.usage.map((u) => `${u.object_type} ${u.name}`),
        confirmLabel: 'Understood',
      })
    } else {
      toast.fail(e)
    }
  }
}
</script>

<template>
  <section class="flex flex-col gap-3">
    <div class="flex items-start justify-between gap-4">
      <p class="text-muted-foreground max-w-prose">
        Named weekly time ranges. Use one as a node's monitoring schedule (outside it nothing is
        polled) or on a notification rule (outside it the destination is told later, once).
      </p>
      <AppButton v-if="canEdit" variant="primary" data-testid="add-schedule" @click="dialog = {}">
        <Plus class="size-3.5" aria-hidden="true" /> Add schedule
      </AppButton>
    </div>

    <StateBlock v-if="loading" state="loading" />
    <StateBlock v-else-if="error" state="error" :message="error.message" @retry="load" />
    <div
      v-else-if="catalog.schedules.length === 0"
      class="bg-card border-border flex flex-col items-center gap-2 rounded-lg border px-6 py-10 text-center"
      data-testid="schedules-empty"
    >
      <CalendarClock class="text-muted-foreground size-6" aria-hidden="true" />
      <p class="font-medium">No schedules yet</p>
      <p class="text-muted-foreground max-w-prose">
        Without a schedule every sensor is monitored and every destination is told at all times.
      </p>
    </div>
    <ul v-else class="flex flex-col gap-2">
      <li
        v-for="s in catalog.schedules"
        :key="s.id"
        class="bg-card border-border rounded-lg border p-3"
        data-testid="schedule-row"
      >
        <div class="flex flex-wrap items-center gap-3">
          <div class="min-w-0 flex-1">
            <p class="font-medium">
              {{ s.name }}
              <span
                class="ml-1 font-mono text-[0.8rem]"
                :class="s.open_now ? 'text-status-up' : 'text-muted-foreground'"
                >{{ s.open_now ? 'open' : 'closed' }}</span
              >
            </p>
            <p class="text-muted-foreground font-mono text-[0.88rem]">{{ describeSpec(s.spec) }}</p>
            <p class="text-muted-foreground text-[0.88rem]">
              {{ usedBy(s) }}.
              <template v-if="s.next_change">
                {{ s.open_now ? 'Closes' : 'Opens' }} {{ formatDateTime(s.next_change) }}.
              </template>
            </p>
          </div>
          <AppButton
            v-if="canEdit"
            size="sm"
            variant="ghost"
            :aria-label="`Edit ${s.name}`"
            @click="dialog = { existing: s }"
          >
            <Pencil class="size-3.5" aria-hidden="true" />
          </AppButton>
          <AppButton
            v-if="canEdit"
            size="sm"
            variant="ghost"
            :aria-label="`Delete ${s.name}`"
            @click="remove(s)"
          >
            <Trash2 class="size-3.5" aria-hidden="true" />
          </AppButton>
        </div>
      </li>
    </ul>
    <p v-if="!canEdit" class="text-muted-foreground">
      Only administrators change schedules. Operators attach them in a node's settings.
    </p>

    <ScheduleDialog v-if="dialog" :existing="dialog.existing" @close="dialog = null" />
  </section>
</template>
