<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { api } from '@/api/client'
import type { MaintenanceWindow, NodeKind, WeekOfMonth, Weekday, WindowTiming } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import {
  fromLocalInput,
  isLocalTime,
  nextQuarter,
  toLocalInput,
  WEEKDAYS,
  WEEKS,
} from '@/lib/calendar'
import type { TreeNode } from '@/lib/treeModel'
import { useSubmit } from '@/lib/useSubmit'
import { useMaintenanceStore } from '@/stores/maintenance'
import { useToastStore } from '@/stores/toast'
import { useTreeStore } from '@/stores/tree'

/**
 * Create a maintenance window on a node, or edit one. A window keeps everything below the node
 * quiet: polling and history go on, but no incident opens and nobody is notified.
 */
const props = defineProps<{
  /** The node to attach a new window to; without it the dialog offers a choice. */
  node?: { type: NodeKind; id: string; name: string }
  existing?: MaintenanceWindow
}>()
const emit = defineEmits<{ close: []; saved: [window: MaintenanceWindow] }>()

const open = ref(true)
watch(open, (v) => !v && emit('close'))

const tree = useTreeStore()
const maintenance = useMaintenanceStore()
const toast = useToastStore()
const form = useSubmit()

type Kind = WindowTiming['type']
const t = props.existing?.timing
const browserZone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'
const firstStart = nextQuarter(Date.now() - 15 * 60 * 1000)

const name = ref(props.existing?.name ?? '')
const reason = ref(props.existing?.reason ?? '')
const stopPolling = ref(props.existing?.stop_polling ?? false)
const kind = ref<Kind>(t?.type ?? 'once')
const nodeChoice = ref(
  props.existing
    ? `${props.existing.node.type}:${props.existing.node.id}`
    : props.node
      ? `${props.node.type}:${props.node.id}`
      : '',
)
const start = ref(toLocalInput(t?.type === 'once' ? new Date(t.start) : firstStart))
const end = ref(
  toLocalInput(
    t?.type === 'once' ? new Date(t.end) : new Date(firstStart.getTime() + 60 * 60 * 1000),
  ),
)
const zone = ref(t && t.type !== 'once' ? t.time_zone : browserZone)
const localStart = ref(t && t.type !== 'once' ? t.start : '22:00')
const hours = ref<string | number>(t && t.type !== 'once' ? t.duration_minutes / 60 : 2)
const days = ref<Weekday[]>(t?.type === 'weekly' ? [...t.days] : ['sun'])
const monthMode = ref<'day' | 'weekday'>(t?.type === 'monthly' ? t.day.type : 'weekday')
const monthDay = ref<string | number>(t?.type === 'monthly' && t.day.type === 'day' ? t.day.day : 1)
const week = ref<WeekOfMonth>(
  t?.type === 'monthly' && t.day.type === 'weekday' ? t.day.week : 'first',
)
const weekday = ref<Weekday>(
  t?.type === 'monthly' && t.day.type === 'weekday' ? t.day.weekday : 'sun',
)
const zones = ref<string[]>([])
const localError = ref('')

onMounted(async () => {
  try {
    zones.value = await api.get('/api/v1/time-zones')
  } catch {
    // A typed zone still works; the server checks it.
  }
})

const KINDS = [
  { value: 'once' as const, label: 'Once' },
  { value: 'weekly' as const, label: 'Every week' },
  { value: 'monthly' as const, label: 'Every month' },
]

function walk(nodes: TreeNode[], out: { value: string; label: string }[]) {
  for (const n of nodes) {
    out.push({ value: n.key, label: `${' '.repeat(n.depth)}${n.kind} ${n.name}` })
    walk(n.children, out)
  }
}
const nodeOptions = computed(() => {
  const out: { value: string; label: string }[] = []
  walk(tree.roots, out)
  return out
})

function toggleDay(d: Weekday, on: boolean) {
  days.value = on ? [...days.value, d] : days.value.filter((x) => x !== d)
}

function timing(): WindowTiming | string {
  if (kind.value === 'once') {
    const a = fromLocalInput(start.value)
    const b = fromLocalInput(end.value)
    if (!a || !b) return 'Enter a start and an end.'
    return { type: 'once', start: a, end: b }
  }
  if (!isLocalTime(localStart.value) || localStart.value === '24:00') {
    return 'The start time is HH:MM, from 00:00 to 23:59.'
  }
  const minutes = Math.round(Number(hours.value) * 60)
  if (!Number.isFinite(minutes) || minutes < 1) return 'The duration must be at least one minute.'
  const common = {
    time_zone: zone.value.trim(),
    start: localStart.value,
    duration_minutes: minutes,
  }
  if (kind.value === 'weekly') return { type: 'weekly', days: days.value, ...common }
  return {
    type: 'monthly',
    day:
      monthMode.value === 'day'
        ? { type: 'day', day: Number(monthDay.value) }
        : { type: 'weekday', week: week.value, weekday: weekday.value },
    ...common,
  }
}

async function submit() {
  const tm = timing()
  if (typeof tm === 'string') {
    localError.value = tm
    return
  }
  const [type, id] = nodeChoice.value.split(':') as [NodeKind, string]
  if (!props.existing && !id) {
    localError.value = 'Choose the node the window applies to.'
    return
  }
  localError.value = ''
  const r = await form.run(async () => {
    if (props.existing) {
      const fresh = await api.get('/api/v1/maintenance-windows/{id}', {
        path: { id: props.existing.id },
      })
      return api.patch(
        '/api/v1/maintenance-windows/{id}',
        {
          version: fresh.version,
          name: name.value.trim(),
          reason: reason.value.trim(),
          timing: tm,
          stop_polling: stopPolling.value,
        },
        { path: { id: props.existing.id } },
      )
    }
    return api.post('/api/v1/maintenance-windows', {
      name: name.value.trim(),
      reason: reason.value.trim(),
      node: { type, id },
      timing: tm,
      stop_polling: stopPolling.value,
    })
  })
  if (r) {
    toast.success(props.existing ? 'Window saved.' : `Scheduled maintenance ${r.name}.`)
    await maintenance.fetch()
    emit('saved', r)
    open.value = false
  }
}

const title = computed(() =>
  props.existing
    ? `Edit ${props.existing.name}`
    : props.node
      ? `Maintenance on ${props.node.type} ${props.node.name}`
      : 'Schedule maintenance',
)
</script>

<template>
  <AppDialog
    v-model:open="open"
    :title="title"
    description="During the window polling and history go on, but no incident opens and nobody is notified. When it ends, sensors are polled before health is decided."
    width="lg"
  >
    <form id="maintenance-form" class="flex flex-col gap-3" @submit.prevent="submit">
      <FormError :message="form.summary.value || localError || null" />
      <FormField v-slot="{ id, invalid }" label="Name" :error="form.field('name')" required>
        <AppInput :id="id" v-model="name" :invalid="invalid" placeholder="Firmware upgrade" />
      </FormField>
      <FormField
        v-slot="{ id, invalid }"
        label="Reason"
        :error="form.field('reason')"
        hint="Shown with the window wherever it appears."
        required
      >
        <AppInput :id="id" v-model="reason" :invalid="invalid" placeholder="Vendor advisory" />
      </FormField>
      <FormField v-if="!node && !existing" v-slot="{ id }" label="Applies to" required>
        <AppSelect
          :id="id"
          v-model="nodeChoice"
          :options="nodeOptions"
          placeholder="Choose a node"
          data-testid="maintenance-node"
        />
      </FormField>
      <FormField v-slot="{ id }" label="When">
        <AppSelect :id="id" v-model="kind" :options="KINDS" data-testid="maintenance-kind" />
      </FormField>

      <div v-if="kind === 'once'" class="grid grid-cols-2 gap-3">
        <FormField v-slot="{ id }" label="Starts" :error="form.field('timing.start')" required>
          <AppInput :id="id" v-model="start" type="datetime-local" mono />
        </FormField>
        <FormField v-slot="{ id }" label="Ends" :error="form.field('timing.end')" required>
          <AppInput :id="id" v-model="end" type="datetime-local" mono />
        </FormField>
      </div>

      <template v-else>
        <div class="grid grid-cols-3 gap-3">
          <FormField v-slot="{ id }" label="Time zone" :error="form.field('timing.time_zone')">
            <AppInput :id="id" v-model="zone" mono list="maintenance-zones" />
            <datalist id="maintenance-zones">
              <option v-for="z in zones" :key="z" :value="z" />
            </datalist>
          </FormField>
          <FormField v-slot="{ id }" label="Starts at" :error="form.field('timing.start')">
            <AppInput :id="id" v-model="localStart" mono placeholder="22:00" />
          </FormField>
          <FormField v-slot="{ id }" label="Hours" :error="form.field('timing.duration_minutes')">
            <AppInput :id="id" v-model="hours" type="number" mono :min="0" />
          </FormField>
        </div>
        <fieldset v-if="kind === 'weekly'" class="flex flex-wrap gap-1">
          <legend class="mb-1 font-medium">On</legend>
          <label
            v-for="d in WEEKDAYS"
            :key="d.value"
            class="border-border flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[0.85rem]"
          >
            <input
              type="checkbox"
              class="accent-[var(--primary)]"
              :checked="days.includes(d.value)"
              @change="toggleDay(d.value, ($event.target as HTMLInputElement).checked)"
            />
            {{ d.short }}
          </label>
        </fieldset>
        <div v-else class="flex flex-wrap items-center gap-2">
          <AppSelect
            v-model="monthMode"
            :options="[
              { value: 'weekday', label: 'On the' },
              { value: 'day', label: 'On day' },
            ]"
            aria-label="Monthly by weekday or by day"
            class="w-32"
          />
          <template v-if="monthMode === 'weekday'">
            <AppSelect
              v-model="week"
              :options="WEEKS"
              aria-label="Week of the month"
              class="w-28"
            />
            <AppSelect
              v-model="weekday"
              :options="WEEKDAYS.map((d) => ({ value: d.value, label: d.long }))"
              aria-label="Day of the week"
              class="w-36"
            />
          </template>
          <template v-else>
            <AppInput
              v-model="monthDay"
              type="number"
              mono
              :min="1"
              :max="31"
              class="w-20"
              aria-label="Day of the month"
            />
            <span class="text-muted-foreground text-[0.88rem]"
              >In a shorter month, its last day.</span
            >
          </template>
        </div>
        <p class="text-muted-foreground text-[0.88rem]">
          The duration is elapsed time, so a window across a clock change still lasts as long.
        </p>
      </template>

      <div class="flex items-center gap-2">
        <input
          id="maintenance-stop"
          v-model="stopPolling"
          type="checkbox"
          class="accent-[var(--primary)]"
        />
        <label for="maintenance-stop"
          >Stop polling during the window as well (no history is recorded)</label
        >
      </div>
    </form>
    <template #footer>
      <AppButton @click="open = false">Cancel</AppButton>
      <AppButton
        type="submit"
        form="maintenance-form"
        variant="primary"
        :loading="form.busy.value"
        data-testid="save-maintenance"
      >
        {{ existing ? 'Save' : 'Schedule maintenance' }}
      </AppButton>
    </template>
  </AppDialog>
</template>
