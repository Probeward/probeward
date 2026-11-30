<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { Trash2 } from '@lucide/vue'
import { api } from '@/api/client'
import SensorPicker from '@/components/forms/SensorPicker.vue'
import AppButton from '@/components/ui/AppButton.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import AppSwitch from '@/components/ui/AppSwitch.vue'
import FormField from '@/components/ui/FormField.vue'
import {
  BUSINESS_PROCESS,
  FUNCTIONS,
  MAX_CHANNELS,
  combinedFromParams,
  combinedToParams,
  emptyChannel,
  keyFromName,
  processFromParams,
  processToParams,
  validateCombined,
  validateProcess,
  type ChannelForm,
  type CombinedForm,
  type Errors,
  type ProcessForm,
  type RuleForm,
} from '@/lib/derivedParams'
import { nodeKey } from '@/lib/treeModel'
import { useTreeStore } from '@/stores/tree'

/**
 * The parameters of a combined sensor or a business process. The sources are picked from the
 * tree and their channels from a list, so no id is typed. The parent reads the result with
 * `build()`, the way the generic form is read.
 */
const props = defineProps<{
  kind: string
  params?: Record<string, unknown>
  /** What the server said about a field, by the field's name inside the parameters. */
  serverErrors?: Record<string, string | undefined>
  /** The sensor being edited, which cannot read itself. */
  selfId?: string
  disabled?: boolean
}>()

const tree = useTreeStore()
const isProcess = computed(() => props.kind === BUSINESS_PROCESS)

const process = reactive<ProcessForm>(processFromParams(props.params))
const combined = reactive<CombinedForm>(combinedFromParams(props.params))
const errors = ref<Errors>({})

watch(
  () => [props.kind, props.params] as const,
  () => {
    Object.assign(process, processFromParams(props.params))
    Object.assign(combined, combinedFromParams(props.params))
    errors.value = {}
  },
)

const err = (field: string) => errors.value[field] ?? props.serverErrors?.[field]

defineExpose({
  /** The parameter object, or the errors that stop it being built. */
  build(): { params: Record<string, unknown>; errors: Errors } {
    const e = isProcess.value ? validateProcess(process) : validateCombined(combined)
    errors.value = e
    const params = isProcess.value ? processToParams(process) : combinedToParams(combined)
    return { params, errors: e }
  },
})

function sensorName(id: string): string {
  const n = tree.built?.byKey.get(nodeKey('sensor', id))
  if (!n) return 'A sensor that no longer exists'
  const dev = n.parentKey ? tree.built?.byKey.get(n.parentKey) : undefined
  return `${dev?.name ?? '?'} / ${n.name}`
}

const exclude = (more: string[] = []) => [...(props.selfId ? [props.selfId] : []), ...more]

// Business process ----------------------------------------------------------------------------
const modeOptions = [
  { value: 'at_least', label: 'at least' },
  { value: 'all', label: 'all' },
]
const downStates = [
  { value: 'down', label: 'down' },
  { value: 'warning_down', label: 'in warning or down' },
]
const unknownOptions = [
  { value: 'warning', label: 'a warning' },
  { value: 'down', label: 'down' },
  { value: 'ignore', label: 'left out' },
]

function addSource(id: string) {
  if (!process.sources.includes(id)) process.sources.push(id)
}
function removeSource(id: string) {
  process.sources = process.sources.filter((s) => s !== id)
}
function setCount(r: RuleForm, v: string | number | undefined) {
  r.count = Number(v)
}

// Combined sensor -----------------------------------------------------------------------------
type ChannelInfo = { key: string; name: string; unit: string }
const known = reactive<Record<string, ChannelInfo[]>>({})

async function load(sensor: string) {
  if (!sensor || known[sensor]) return
  known[sensor] = []
  try {
    const d = await api.get('/api/v1/sensors/{id}', { path: { id: sensor } })
    known[sensor] = d.channels.map((c) => ({ key: c.key, name: c.name, unit: c.unit }))
  } catch {
    // The sensor is gone or hidden: its inputs show as they are.
  }
}
watch(
  () => combined.channels.flatMap((c) => c.inputs.map((i) => i.sensor)),
  (ids) => ids.forEach((i) => void load(i)),
  { immediate: true },
)

const channelsOf = (sensor: string) => known[sensor] ?? []
const channelLabel = (sensor: string, key: string) => {
  const c = channelsOf(sensor).find((x) => x.key === key)
  return c ? (c.unit ? `${c.name} (${c.unit})` : c.name) : key
}

function addInput(c: ChannelForm, sensor: string) {
  void load(sensor)
  c.inputs.push({ sensor, channel: '' })
  // The first channel the sensor has, once it is known, is the likely choice.
  const idx = c.inputs.length - 1
  const stop = watch(
    () => channelsOf(sensor),
    (list) => {
      if (list.length && c.inputs[idx] && !c.inputs[idx].channel)
        c.inputs[idx].channel = list[0]!.key
      if (list.length) stop()
    },
    { immediate: true },
  )
}
function setName(c: ChannelForm, v: string | number | undefined) {
  c.name = String(v ?? '')
  if (!c.keyTouched) c.key = keyFromName(c.name)
}
function setKey(c: ChannelForm, v: string | number | undefined) {
  c.key = String(v ?? '')
  c.keyTouched = true
}
function addChannel() {
  if (combined.channels.length < MAX_CHANNELS) combined.channels.push(emptyChannel())
}
function removeChannel(i: number) {
  combined.channels.splice(i, 1)
}
</script>

<template>
  <div class="flex flex-col gap-4" data-testid="derived-params">
    <!-- Business process -->
    <template v-if="isProcess">
      <FormField v-slot="{ invalid }" label="Sources" required :error="err('sources')">
        <div class="flex flex-col gap-2">
          <ul v-if="process.sources.length" class="divide-border divide-y" data-testid="sources">
            <li
              v-for="s in process.sources"
              :key="s"
              class="flex items-center gap-2 py-1"
              :class="invalid ? 'text-destructive' : ''"
            >
              <span class="flex-1">{{ sensorName(s) }}</span>
              <AppButton
                v-if="!disabled"
                size="sm"
                variant="ghost"
                :aria-label="`Remove ${sensorName(s)}`"
                @click="removeSource(s)"
              >
                <Trash2 class="size-3.5" aria-hidden="true" />
              </AppButton>
            </li>
          </ul>
          <p v-else class="text-muted-foreground">No sensors chosen yet.</p>
          <SensorPicker
            v-if="!disabled"
            label="Add a sensor to the process"
            input-id="process-source-search"
            :exclude="exclude(process.sources)"
            @pick="addSource"
          />
        </div>
      </FormField>

      <div class="flex flex-col gap-2">
        <h3 class="font-label">Rules</h3>
        <div class="flex flex-wrap items-center gap-2" data-testid="down-rule">
          <span class="w-28">Down when</span>
          <AppSelect
            v-model="process.down.mode"
            class="!w-28"
            aria-label="Down rule: how many"
            :options="modeOptions"
            :disabled="disabled"
          />
          <AppInput
            v-if="process.down.mode === 'at_least'"
            class="!w-16"
            type="number"
            :min="1"
            :model-value="process.down.count"
            aria-describedby="down-rule-hint"
            :invalid="Boolean(err('down_when') ?? err('down_when.at_least'))"
            :disabled="disabled"
            @update:model-value="setCount(process.down, $event)"
          />
          <span>of the sources are</span>
          <AppSelect
            v-model="process.down.states"
            class="!w-44"
            aria-label="Down rule: which states"
            :options="downStates"
            :disabled="disabled"
          />
        </div>
        <p
          v-if="err('down_when') ?? err('down_when.at_least')"
          class="text-destructive"
          role="alert"
        >
          {{ err('down_when') ?? err('down_when.at_least') }}
        </p>
        <div class="flex flex-wrap items-center gap-2" data-testid="warning-rule">
          <span class="w-28">Warning when</span>
          <AppSelect
            v-model="process.warning.mode"
            class="!w-28"
            aria-label="Warning rule: how many"
            :options="modeOptions"
            :disabled="disabled"
          />
          <AppInput
            v-if="process.warning.mode === 'at_least'"
            class="!w-16"
            type="number"
            :min="1"
            :model-value="process.warning.count"
            :invalid="Boolean(err('warning_when') ?? err('warning_when.at_least'))"
            :disabled="disabled"
            @update:model-value="setCount(process.warning, $event)"
          />
          <span>of the sources are</span>
          <AppSelect
            v-model="process.warning.states"
            class="!w-44"
            aria-label="Warning rule: which states"
            :options="downStates"
            :disabled="disabled"
          />
        </div>
        <p
          v-if="err('warning_when') ?? err('warning_when.at_least')"
          class="text-destructive"
          role="alert"
        >
          {{ err('warning_when') ?? err('warning_when.at_least') }}
        </p>
        <p id="down-rule-hint" class="text-muted-foreground text-[0.92rem]">
          The process is down when the first rule holds, in warning when only the second does, and
          up otherwise.
        </p>
      </div>

      <FormField
        v-slot="{ id }"
        label="A source that cannot be read counts as"
        hint="Paused, stale, deleted or on a probe that is not reporting. One that has not been sampled yet is always left out."
      >
        <AppSelect
          :id="id"
          v-model="process.unknownAs"
          class="!w-44"
          :options="unknownOptions"
          :disabled="disabled"
        />
      </FormField>
    </template>

    <!-- Combined sensor -->
    <template v-else>
      <p v-if="err('channels')" class="text-destructive" role="alert">{{ err('channels') }}</p>
      <section
        v-for="(c, i) in combined.channels"
        :key="i"
        class="border-border flex flex-col gap-3 rounded-md border p-3"
        :data-testid="`channel-${i}`"
      >
        <header class="flex items-center justify-between">
          <h3 class="font-label">Channel {{ i + 1 }}</h3>
          <AppButton
            v-if="!disabled && combined.channels.length > 1"
            size="sm"
            variant="ghost"
            :aria-label="`Remove channel ${i + 1}`"
            @click="removeChannel(i)"
          >
            <Trash2 class="size-3.5" aria-hidden="true" />
          </AppButton>
        </header>
        <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <FormField
            v-slot="{ id, invalid }"
            label="Name"
            required
            :error="err(`channels[${i}].name`)"
          >
            <AppInput
              :id="id"
              :model-value="c.name"
              :invalid="invalid"
              :disabled="disabled"
              @update:model-value="setName(c, $event)"
            />
          </FormField>
          <FormField v-slot="{ id }" label="Function" required>
            <AppSelect :id="id" v-model="c.fn" :options="FUNCTIONS" :disabled="disabled" />
          </FormField>
          <FormField
            v-slot="{ id, invalid }"
            label="Key"
            hint="Letters, digits and underscores. History is kept under it."
            :error="err(`channels[${i}].key`)"
          >
            <AppInput
              :id="id"
              :model-value="c.key"
              :invalid="invalid"
              mono
              :disabled="disabled"
              @update:model-value="setKey(c, $event)"
            />
          </FormField>
          <FormField v-slot="{ id }" label="Unit" hint="Such as bit/s or %. Optional.">
            <AppInput :id="id" v-model="c.unit" :disabled="disabled" />
          </FormField>
        </div>

        <div class="flex flex-col gap-2">
          <h4 class="text-[0.92rem] font-medium">
            Inputs<span v-if="c.fn === 'difference'" class="text-muted-foreground">
              (the first minus the second)</span
            >
          </h4>
          <p v-if="err(`channels[${i}].inputs`)" class="text-destructive" role="alert">
            {{ err(`channels[${i}].inputs`) }}
          </p>
          <ul v-if="c.inputs.length" class="flex flex-col gap-1.5">
            <li
              v-for="(inp, j) in c.inputs"
              :key="j"
              class="flex flex-wrap items-center gap-2"
              :data-testid="`input-${i}-${j}`"
            >
              <span class="min-w-48 flex-1">{{ sensorName(inp.sensor) }}</span>
              <AppSelect
                v-model="inp.channel"
                class="!w-56"
                :aria-label="`Channel of ${sensorName(inp.sensor)}`"
                :options="
                  channelsOf(inp.sensor).length
                    ? channelsOf(inp.sensor).map((x) => ({
                        value: x.key,
                        label: channelLabel(inp.sensor, x.key),
                      }))
                    : [{ value: inp.channel, label: inp.channel || 'Loading channels...' }]
                "
                :disabled="disabled"
              />
              <AppButton
                v-if="!disabled"
                size="sm"
                variant="ghost"
                :aria-label="`Remove input ${j + 1}`"
                @click="c.inputs.splice(j, 1)"
              >
                <Trash2 class="size-3.5" aria-hidden="true" />
              </AppButton>
            </li>
          </ul>
          <SensorPicker
            v-if="!disabled"
            :label="`Add an input to channel ${i + 1}`"
            :input-id="`input-search-${i}`"
            :exclude="exclude()"
            @pick="addInput(c, $event)"
          />
        </div>
      </section>
      <div v-if="!disabled">
        <AppButton size="sm" data-testid="add-channel" @click="addChannel">Add a channel</AppButton>
      </div>

      <div class="flex items-center gap-2">
        <AppSwitch
          id="state-from-sources"
          v-model="combined.stateFromSources"
          :disabled="disabled"
          aria-label="State from the sources"
        />
        <label for="state-from-sources"
          >Take the state from the sources: the worst of them. Limits on the computed channels apply
          either way.</label
        >
      </div>
      <FormField
        v-slot="{ id }"
        label="When an input has no value"
        hint="A source that is paused, stale or deleted has no value."
      >
        <AppSelect
          :id="id"
          v-model="combined.missing"
          class="!w-80"
          :options="[
            { value: 'unknown', label: 'The channel has no value' },
            { value: 'skip', label: 'Compute it from the inputs that have one' },
          ]"
          :disabled="disabled"
        />
      </FormField>
    </template>
  </div>
</template>
