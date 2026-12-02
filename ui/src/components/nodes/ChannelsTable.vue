<script setup lang="ts">
import { ref } from 'vue'
import type { AnomalySettings, ChannelDetail, Limits } from '@/api/types'
import AnomalyForm from '@/components/nodes/AnomalyForm.vue'
import LevelBadge from '@/components/status/LevelBadge.vue'
import AppButton from '@/components/ui/AppButton.vue'
import AppInput from '@/components/ui/AppInput.vue'
import { anomalySource, describeAnomaly, effectiveSettings } from '@/lib/anomaly'
import { limitState } from '@/lib/chartData'
import { formatValue } from '@/lib/format'
import { valueLabel } from '@/lib/channelNames'

const props = defineProps<{
  channels: ChannelDetail[]
  /** Live values by channel key, newer than the ones in `channels`. */
  values: Map<string, number | null>
  canEdit: boolean
  busy: boolean
  error: string | null
  /** The sensor's own anomaly settings by channel, and those in force (defaults overlaid). */
  anomalyOverrides?: Record<string, AnomalySettings>
  anomalyEffective?: Record<string, AnomalySettings>
}>()
const emit = defineEmits<{
  save: [key: string, limits: Limits]
  reset: [key: string]
  'save-anomaly': [key: string, settings: AnomalySettings]
  'reset-anomaly': [key: string]
}>()

const editing = ref<string | null>(null)
const editingAnomaly = ref<string | null>(null)
// A number input yields a number once it holds a valid one, so a field is text or a number.
const draft = ref<Record<'error_min' | 'warn_min' | 'warn_max' | 'error_max', string | number>>({
  error_min: '',
  warn_min: '',
  warn_max: '',
  error_max: '',
})
const localError = ref('')

const FIELDS = [
  ['error_min', 'Error below'],
  ['warn_min', 'Warning below'],
  ['warn_max', 'Warning above'],
  ['error_max', 'Error above'],
] as const

/** The limits with the channel's unit, so `warn > 90 %` and `error > 5 s` read as they are. */
function describe(l: Limits | null | undefined, unit: string): string {
  if (!l) return 'none'
  const parts: string[] = []
  if (l.error_min != null) parts.push(`error < ${formatValue(l.error_min, unit)}`)
  if (l.warn_min != null) parts.push(`warn < ${formatValue(l.warn_min, unit)}`)
  if (l.warn_max != null) parts.push(`warn > ${formatValue(l.warn_max, unit)}`)
  if (l.error_max != null) parts.push(`error > ${formatValue(l.error_max, unit)}`)
  return parts.length ? parts.join(', ') : 'none'
}

/** The last value as the channel shows it: a labelled state reads `Running (1)`. */
function shown(c: ChannelDetail): string {
  const v = liveValue(c)
  if (v === null) return 'no value'
  const label = valueLabel(v, c)
  return label ? `${label} (${v})` : formatValue(v, c.unit)
}

function start(c: ChannelDetail) {
  editing.value = c.key
  localError.value = ''
  const src = c.override_limits ?? c.effective_limits ?? {}
  draft.value = {
    error_min: src.error_min != null ? String(src.error_min) : '',
    warn_min: src.warn_min != null ? String(src.warn_min) : '',
    warn_max: src.warn_max != null ? String(src.warn_max) : '',
    error_max: src.error_max != null ? String(src.error_max) : '',
  }
}

function save(key: string) {
  const limits: Limits = {}
  for (const [f] of FIELDS) {
    const t = String(draft.value[f]).trim()
    if (t === '') continue
    const n = Number(t)
    if (!Number.isFinite(n)) {
      localError.value = 'Limits must be numbers.'
      return
    }
    limits[f] = n
  }
  localError.value = ''
  emit('save', key, limits)
}

function liveValue(c: ChannelDetail): number | null {
  return props.values.has(c.key) ? (props.values.get(c.key) ?? null) : (c.last_value ?? null)
}

const STATE_LEVEL = { ok: 'up', warning: 'warning', down: 'down', none: 'unknown' } as const
const STATE_LABEL = {
  ok: 'Within limits',
  warning: 'Over warning limit',
  down: 'Over error limit',
  none: 'No value',
} as const

defineExpose({
  stop: () => {
    editing.value = null
    editingAnomaly.value = null
  },
})
</script>

<template>
  <section class="bg-card border-border rounded-lg border" data-testid="channels">
    <header class="border-border border-b px-4 py-2.5"><h2 class="font-label">Channels</h2></header>
    <div class="overflow-x-auto">
      <table class="w-full min-w-[40rem] text-left">
        <thead>
          <tr class="text-muted-foreground border-border border-b">
            <th class="font-label px-4 py-2 font-normal">Channel</th>
            <th class="font-label px-2 py-2 font-normal">Last good value</th>
            <th class="font-label px-2 py-2 font-normal">Limit state</th>
            <th class="font-label px-2 py-2 font-normal">Limits</th>
            <th class="font-label px-2 py-2 font-normal">Anomaly detection</th>
            <th class="px-2 py-2" />
          </tr>
        </thead>
        <tbody class="divide-border divide-y">
          <template v-for="c in channels" :key="c.key">
            <tr :data-testid="`channel-${c.key}`">
              <td class="px-4 py-2 align-top">
                {{ c.name }}
                <span class="text-muted-foreground block font-mono text-[0.78rem]">{{
                  c.key
                }}</span>
              </td>
              <td class="px-2 py-2 align-top font-mono">
                {{ shown(c) }}
              </td>
              <td class="px-2 py-2 align-top">
                <LevelBadge
                  :level="STATE_LEVEL[limitState(liveValue(c), c.effective_limits)]"
                  :label="STATE_LABEL[limitState(liveValue(c), c.effective_limits)]"
                />
              </td>
              <td class="px-2 py-2 align-top text-[0.9rem]">
                <span class="font-mono">{{ describe(c.effective_limits, c.unit) }}</span>
                <span class="text-muted-foreground block text-[0.82rem]">
                  {{ c.override_limits ? 'Overridden on this sensor' : 'Template default' }}
                </span>
              </td>
              <td class="px-2 py-2 align-top text-[0.9rem]" :data-testid="`anomaly-${c.key}`">
                <span class="font-mono">{{
                  describeAnomaly(effectiveSettings(c.key, anomalyEffective), c.unit)
                }}</span>
                <span class="text-muted-foreground block text-[0.82rem]">
                  {{
                    anomalySource(c.key, anomalyOverrides) === 'override'
                      ? 'Overridden on this sensor'
                      : 'Default'
                  }}
                </span>
              </td>
              <td class="px-2 py-2 text-right align-top whitespace-nowrap">
                <template v-if="canEdit && editing !== c.key">
                  <AppButton size="sm" :data-testid="`edit-limits-${c.key}`" @click="start(c)"
                    >Limits</AppButton
                  >
                  <AppButton
                    size="sm"
                    :data-testid="`edit-anomaly-${c.key}`"
                    @click="editingAnomaly = c.key"
                    >Anomaly</AppButton
                  >
                  <AppButton
                    v-if="c.override_limits"
                    size="sm"
                    variant="ghost"
                    :loading="busy"
                    @click="emit('reset', c.key)"
                  >
                    Reset to template default
                  </AppButton>
                </template>
              </td>
            </tr>
            <tr v-if="editingAnomaly === c.key">
              <td colspan="6" class="bg-muted/40 px-4 py-3">
                <AnomalyForm
                  :settings="effectiveSettings(c.key, anomalyEffective)"
                  :source="anomalySource(c.key, anomalyOverrides)"
                  :unit="c.unit"
                  :busy="busy"
                  :error="error"
                  @save="(v) => emit('save-anomaly', c.key, v)"
                  @reset="emit('reset-anomaly', c.key)"
                  @cancel="editingAnomaly = null"
                />
              </td>
            </tr>
            <tr v-if="editing === c.key">
              <td colspan="6" class="bg-muted/40 px-4 py-3">
                <form class="flex flex-wrap items-end gap-3" @submit.prevent="save(c.key)">
                  <label v-for="[f, label] in FIELDS" :key="f" class="flex flex-col gap-1">
                    <span class="text-[0.88rem]"
                      >{{ label
                      }}<span v-if="c.unit" class="text-muted-foreground">
                        ({{ c.unit }})</span
                      ></span
                    >
                    <AppInput v-model="draft[f]" type="number" mono class="w-32" />
                  </label>
                  <AppButton type="submit" variant="primary" :loading="busy">Save limits</AppButton>
                  <AppButton variant="ghost" @click="editing = null">Cancel</AppButton>
                </form>
                <p v-if="localError || error" class="text-destructive mt-2" role="alert">
                  {{ localError || error }}
                </p>
                <p class="text-muted-foreground mt-2 text-[0.85rem]">
                  Leave a field empty for no limit. A value beyond a warning limit is Warning;
                  beyond an error limit it is Down.
                </p>
              </td>
            </tr>
          </template>
        </tbody>
      </table>
    </div>
  </section>
</template>
