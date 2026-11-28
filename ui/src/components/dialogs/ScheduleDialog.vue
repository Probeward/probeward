<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import { Plus, Trash2 } from '@lucide/vue'
import { api } from '@/api/client'
import type { Schedule, Weekday } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import AppInput from '@/components/ui/AppInput.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import { isLocalTime, parseDates, WEEKDAYS } from '@/lib/calendar'
import { useSubmit } from '@/lib/useSubmit'
import { useCatalogStore } from '@/stores/catalog'
import { useToastStore } from '@/stores/toast'

// Create or edit a schedule: weekly time ranges in one time zone, plus closed dates.
const props = defineProps<{ existing?: Schedule }>()
const emit = defineEmits<{ close: []; saved: [schedule: Schedule] }>()

const open = ref(true)
watch(open, (v) => !v && emit('close'))

const catalog = useCatalogStore()
const toast = useToastStore()
const form = useSubmit()

interface RangeRow {
  days: Weekday[]
  start: string
  end: string
}

const browserZone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'
const name = ref(props.existing?.name ?? '')
const zone = ref(props.existing?.spec.time_zone ?? browserZone)
const ranges = ref<RangeRow[]>(
  props.existing?.spec.ranges.map((r) => ({ days: [...r.days], start: r.start, end: r.end })) ?? [
    { days: ['mon', 'tue', 'wed', 'thu', 'fri'], start: '08:00', end: '17:00' },
  ],
)
const exceptions = ref((props.existing?.spec.exceptions ?? []).join('\n'))
const zones = ref<string[]>([])
const localError = ref('')

onMounted(async () => {
  try {
    zones.value = await api.get('/api/v1/time-zones')
  } catch {
    // The field still accepts a typed zone; the server checks it.
  }
})

function toggleDay(r: RangeRow, d: Weekday, on: boolean) {
  r.days = on ? [...r.days, d] : r.days.filter((x) => x !== d)
}

function addRange() {
  ranges.value = [...ranges.value, { days: ['sat'], start: '09:00', end: '12:00' }]
}

function removeRange(i: number) {
  ranges.value = ranges.value.filter((_, k) => k !== i)
}

async function submit() {
  const ex = parseDates(exceptions.value)
  if (ex.invalid.length) {
    localError.value = `Not a date (YYYY-MM-DD): ${ex.invalid.join(', ')}`
    return
  }
  const bad = ranges.value.findIndex((r) => !isLocalTime(r.start) || !isLocalTime(r.end))
  if (bad >= 0) {
    localError.value = `Range ${bad + 1}: times are HH:MM, from 00:00 to 24:00.`
    return
  }
  localError.value = ''
  const spec = {
    time_zone: zone.value.trim(),
    ranges: ranges.value.map((r) => ({ days: r.days, start: r.start, end: r.end })),
    exceptions: ex.dates,
  }
  const r = await form.run(async () => {
    if (props.existing) {
      const fresh = await api.get('/api/v1/schedules/{id}', { path: { id: props.existing.id } })
      return api.patch(
        '/api/v1/schedules/{id}',
        { version: fresh.version, name: name.value.trim(), spec },
        { path: { id: props.existing.id } },
      )
    }
    return api.post('/api/v1/schedules', { name: name.value.trim(), spec })
  })
  if (r) {
    toast.success(props.existing ? 'Schedule saved.' : `Created schedule ${r.name}.`)
    await catalog.fetchSchedules()
    emit('saved', r)
    open.value = false
  }
}
</script>

<template>
  <AppDialog
    v-model:open="open"
    :title="existing ? `Edit ${existing.name}` : 'Add schedule'"
    description="Open during these local times each week. Clock changes follow the zone: a range starts the first moment the local clock reaches its start."
    width="lg"
  >
    <form id="schedule-form" class="flex flex-col gap-3" @submit.prevent="submit">
      <FormError :message="form.summary.value || localError || null" />
      <FormField v-slot="{ id, invalid }" label="Name" :error="form.field('name')" required>
        <AppInput :id="id" v-model="name" :invalid="invalid" placeholder="Office hours" />
      </FormField>
      <FormField
        v-slot="{ id, invalid }"
        label="Time zone"
        :error="form.field('spec.time_zone')"
        hint="An IANA zone such as Europe/Sarajevo, or UTC."
        required
      >
        <AppInput
          :id="id"
          v-model="zone"
          mono
          :invalid="invalid"
          list="schedule-zones"
          data-testid="schedule-zone"
        />
        <datalist id="schedule-zones">
          <option v-for="z in zones" :key="z" :value="z" />
        </datalist>
      </FormField>

      <fieldset class="flex flex-col gap-2">
        <legend class="font-medium">Weekly time ranges</legend>
        <p v-if="form.field('spec.ranges')" class="text-destructive" role="alert">
          {{ form.field('spec.ranges') }}
        </p>
        <div
          v-for="(r, i) in ranges"
          :key="i"
          class="border-border flex flex-wrap items-center gap-2 rounded-md border p-2"
          data-testid="schedule-range"
        >
          <div class="flex flex-wrap gap-1" role="group" :aria-label="`Days of range ${i + 1}`">
            <label
              v-for="d in WEEKDAYS"
              :key="d.value"
              class="border-border flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[0.85rem]"
            >
              <input
                type="checkbox"
                class="accent-[var(--primary)]"
                :checked="r.days.includes(d.value)"
                @change="toggleDay(r, d.value, ($event.target as HTMLInputElement).checked)"
              />
              {{ d.short }}
            </label>
          </div>
          <AppInput
            v-model="r.start"
            mono
            class="w-20"
            :aria-label="`Start of range ${i + 1}`"
            placeholder="08:00"
          />
          <span class="text-muted-foreground">to</span>
          <AppInput
            v-model="r.end"
            mono
            class="w-20"
            :aria-label="`End of range ${i + 1}`"
            placeholder="17:00"
          />
          <AppButton
            size="sm"
            variant="ghost"
            :aria-label="`Remove range ${i + 1}`"
            :disabled="ranges.length === 1"
            @click="removeRange(i)"
          >
            <Trash2 class="size-3.5" aria-hidden="true" />
          </AppButton>
        </div>
        <p class="text-muted-foreground text-[0.88rem]">
          An end at or before the start runs past midnight. Use 00:00 to 24:00 for a whole day.
        </p>
        <div>
          <AppButton size="sm" @click="addRange">
            <Plus class="size-3.5" aria-hidden="true" /> Add range
          </AppButton>
        </div>
      </fieldset>

      <FormField
        v-slot="{ id }"
        label="Closed on"
        :error="form.field('spec.exceptions')"
        hint="Dates (YYYY-MM-DD) on which the schedule stays closed all day, one per line. Public holidays, for example."
      >
        <textarea
          :id="id"
          v-model="exceptions"
          rows="3"
          class="border-input bg-background w-full rounded-md border px-2.5 py-1.5 font-mono text-[0.9rem]"
          placeholder="2026-12-25"
        />
      </FormField>
    </form>
    <template #footer>
      <AppButton @click="open = false">Cancel</AppButton>
      <AppButton type="submit" form="schedule-form" variant="primary" :loading="form.busy.value">
        {{ existing ? 'Save' : 'Add schedule' }}
      </AppButton>
    </template>
  </AppDialog>
</template>
