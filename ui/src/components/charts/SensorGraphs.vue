<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { api, ApiError } from '@/api/client'
import type {
  AnomalySettings,
  AvailabilityResponse,
  BandResponse,
  ChannelDetail,
  SeriesResponse,
} from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { bandWindow } from '@/lib/anomalyBand'
import {
  CUSTOM_RANGE,
  failureMarks,
  formatAvailability,
  RANGES,
  resolutionLabel,
  toLocalInput,
} from '@/lib/chartData'
import ChannelChart from './ChannelChart.vue'

const props = defineProps<{
  sensorId: string
  channels: ChannelDetail[]
  /** Changes whenever the sensor was polled, so the graphs follow new data. */
  pollStamp: string | null | undefined
  /** The sensor's effective anomaly settings by channel; a channel with detection on has a band. */
  anomaly?: Record<string, AnomalySettings>
}>()

const rangeKey = ref('24h')
const isCustom = computed(() => rangeKey.value === CUSTOM_RANGE)
const range = computed(() => RANGES.find((r) => r.key === rangeKey.value) ?? RANGES[2]!)

// A custom range is two local date-times; they apply when asked, not on every keystroke.
const customFrom = ref(toLocalInput(new Date(Date.now() - 3 * 86_400_000)))
const customTo = ref(toLocalInput(new Date()))
const applied = ref<{ from: number; to: number } | null>(null)
const customError = ref('')

const series = ref<SeriesResponse | null>(null)
const availability = ref<AvailabilityResponse | null>(null)
const failures = ref<number[]>([])
const bands = ref<Map<string, BandResponse>>(new Map())
const error = ref<ApiError | null>(null)
const loading = ref(true)
const windowStart = ref(Date.now() - 24 * 3600_000)
const windowEnd = ref(Date.now())
let generation = 0
let bandsFor = ''
let bandsAt = 0

function currentWindow(): { from: number; to: number } | null {
  if (isCustom.value) return applied.value
  const to = Date.now()
  return { from: to - range.value.hours * 3600_000, to }
}

/** The usual range of every watched channel; a channel that has none, or fails, just has no band. */
async function loadBands(from: number, to: number): Promise<Map<string, BandResponse>> {
  const w = bandWindow(from, to)
  const watched = props.channels.filter(
    (c) => props.anomaly?.[c.key] && props.anomaly[c.key]?.direction !== 'off',
  )
  const out = new Map<string, BandResponse>()
  await Promise.all(
    watched.map(async (c) => {
      try {
        out.set(
          c.key,
          await api.get('/api/v1/sensors/{id}/band', {
            path: { id: props.sensorId },
            query: {
              channel: c.key,
              from: new Date(w.from).toISOString(),
              to: new Date(w.to).toISOString(),
            },
          }),
        )
      } catch {
        /* the graph is still useful without its band */
      }
    }),
  )
  return out
}

async function load() {
  const w = currentWindow()
  if (!w) {
    loading.value = false
    return
  }
  const mine = ++generation
  const query = { from: new Date(w.from).toISOString(), to: new Date(w.to).toISOString() }
  try {
    const [s, a] = await Promise.all([
      api.get('/api/v1/sensors/{id}/series', {
        path: { id: props.sensorId },
        query: { ...query, max_points: 240 },
      }),
      // The availability figure is a bonus: the graphs do not wait on its failure.
      api
        .get('/api/v1/sensors/{id}/availability', { path: { id: props.sensorId }, query })
        .catch(() => null),
    ])
    if (mine !== generation) return
    // The band only changes every 5 minutes; asking for it at every poll would move up to 31 days of
    // points each time.
    const bandKey = `${props.sensorId}|${rangeKey.value}|${applied.value?.from}|${JSON.stringify(props.anomaly ?? {})}`
    if (bandKey !== bandsFor || Date.now() - bandsAt > 5 * 60_000) {
      bands.value = await loadBands(w.from, w.to)
      bandsFor = bandKey
      bandsAt = Date.now()
    }
    if (mine !== generation) return
    series.value = s
    availability.value = a
    // The series lists the failed polls it still has raw scans for, and counts the rest per
    // bucket; the downsampled values alone only show a gap.
    failures.value = failureMarks(
      s.failures.map((x) => Date.parse(x.ts)),
      s.outcome_buckets,
      s.bucket_secs,
    )
    windowStart.value = w.from
    windowEnd.value = w.to
    error.value = null
  } catch (e) {
    if (mine !== generation) return
    error.value = e instanceof ApiError ? e : null
  } finally {
    if (mine === generation) loading.value = false
  }
}

function pick(key: string) {
  rangeKey.value = key
  if (key === CUSTOM_RANGE && !applied.value) applyCustom()
}

function applyCustom() {
  const from = new Date(customFrom.value).getTime()
  const to = new Date(customTo.value).getTime()
  if (Number.isNaN(from) || Number.isNaN(to)) {
    customError.value = 'Enter both a start and an end.'
    return
  }
  if (from >= to) {
    customError.value = 'The end must be after the start.'
    return
  }
  customError.value = ''
  applied.value = { from, to }
  loading.value = true
  void load()
}

watch(
  [() => props.sensorId, rangeKey],
  () => {
    if (isCustom.value && !applied.value) return
    loading.value = true
    void load()
  },
  { immediate: true },
)

// A new poll arrived: refresh, at most every few seconds. A custom range is fixed in the past.
let timer: ReturnType<typeof setTimeout> | null = null
watch(
  () => props.pollStamp,
  () => {
    if (timer || isCustom.value) return
    timer = setTimeout(() => {
      timer = null
      void load()
    }, 3000)
  },
)
onBeforeUnmount(() => timer && clearTimeout(timer))

const byKey = computed(() => new Map((series.value?.channels ?? []).map((c) => [c.key, c.points])))
const resolution = computed(() =>
  series.value ? resolutionLabel(series.value.level, series.value.bucket_secs) : '',
)
const availabilityText = computed(() =>
  formatAvailability(availability.value?.availability_percent),
)
const availabilityDetail = computed(() => {
  const a = availability.value
  if (!a) return ''
  if (a.polls === 0) return 'No polls in this range.'
  return `${a.polls} polls: ${a.up} up, ${a.warning} warning, ${a.down} down, ${a.failed} failed`
})
</script>

<template>
  <section aria-label="Graphs" data-testid="graphs">
    <div class="mb-2 flex flex-wrap items-center justify-between gap-2">
      <h2 class="font-label">Graphs</h2>
      <div class="flex flex-wrap gap-1" role="group" aria-label="Time range">
        <button
          v-for="r in RANGES"
          :key="r.key"
          class="border-input hover:bg-accent h-6 rounded-md border px-2 font-mono text-[0.85rem]"
          :class="rangeKey === r.key ? 'bg-accent border-primary' : ''"
          :aria-pressed="rangeKey === r.key"
          :data-testid="`range-${r.key}`"
          @click="pick(r.key)"
        >
          {{ r.label }}
        </button>
        <button
          class="border-input hover:bg-accent h-6 rounded-md border px-2 font-mono text-[0.85rem]"
          :class="isCustom ? 'bg-accent border-primary' : ''"
          :aria-pressed="isCustom"
          data-testid="range-custom"
          @click="pick(CUSTOM_RANGE)"
        >
          Custom
        </button>
      </div>
    </div>
    <form
      v-if="isCustom"
      class="mb-2 flex flex-wrap items-end gap-2"
      data-testid="custom-range"
      @submit.prevent="applyCustom"
    >
      <label class="flex flex-col gap-0.5">
        <span class="font-label">From</span>
        <input
          v-model="customFrom"
          type="datetime-local"
          class="border-input bg-background h-7.5 rounded-md border px-2 font-mono text-[0.88rem]"
          data-testid="custom-from"
        />
      </label>
      <label class="flex flex-col gap-0.5">
        <span class="font-label">To</span>
        <input
          v-model="customTo"
          type="datetime-local"
          class="border-input bg-background h-7.5 rounded-md border px-2 font-mono text-[0.88rem]"
          data-testid="custom-to"
        />
      </label>
      <AppButton type="submit" size="md" data-testid="custom-apply">Show</AppButton>
      <p v-if="customError" class="text-destructive" role="alert">{{ customError }}</p>
    </form>
    <StateBlock v-if="loading && !series" state="loading" />
    <StateBlock v-else-if="error && !series" state="error" :message="error.message" @retry="load" />
    <template v-else>
      <p
        v-if="series"
        class="text-muted-foreground mb-2 flex flex-wrap items-baseline gap-x-4 gap-y-0.5 text-[0.88rem]"
      >
        <span data-testid="graph-resolution">{{ resolution }}</span>
        <span data-testid="availability" :title="availabilityDetail">
          Availability
          <span class="text-foreground font-mono" data-testid="availability-value">{{
            availabilityText
          }}</span>
          <span v-if="availability && availability.polls > 0" class="font-mono">
            ({{ availability.polls }} polls)</span
          >
        </span>
      </p>
      <div class="grid gap-3 lg:grid-cols-2">
        <ChannelChart
          v-for="c in channels"
          :key="c.key"
          :name="c.name"
          :unit="c.unit"
          :points="byKey.get(c.key) ?? []"
          :bucket-secs="series?.bucket_secs ?? 60"
          :from="windowStart"
          :to="windowEnd"
          :limits="c.effective_limits"
          :failures="failures"
          :band="bands.get(c.key) ?? null"
        />
      </div>
    </template>
    <p class="text-muted-foreground mt-2 text-[0.85rem]">
      The line is the average of each time slot and the band is its minimum to maximum. A break in
      the line means no value was recorded. Violet marks are failed polls<template
        v-if="series && series.level !== 'raw'"
      >
        (in rolled-up ranges, the middle of each slot that had failed polls)</template
      ><template v-if="series?.failures_truncated"> (only the newest 2000 in this range)</template>.
      Availability is the share of polls that found the sensor up or warning; down and failed polls
      count against it.
    </p>
  </section>
</template>
