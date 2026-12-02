<script setup lang="ts">
import { computed, ref } from 'vue'
import type { AnomalySettings } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import {
  checkAnomalyDraft,
  DIRECTION_LABEL,
  DIRECTIONS,
  draftOf,
  SENSITIVITIES,
  SENSITIVITY_LABEL,
  type AnomalySource,
} from '@/lib/anomaly'

const props = defineProps<{
  /** The value in force now: the sensor's override, else the template's default. */
  settings: AnomalySettings
  source: AnomalySource
  unit: string
  busy: boolean
  /** A server-side message, for example the 422 naming this channel. */
  error: string | null
}>()
const emit = defineEmits<{
  save: [settings: AnomalySettings]
  reset: []
  cancel: []
}>()

const draft = ref(draftOf(props.settings))
const submitted = ref(false)
const check = computed(() => checkAnomalyDraft(draft.value))
const off = computed(() => draft.value.direction === 'off')

function save() {
  submitted.value = true
  if (check.value.settings) emit('save', check.value.settings)
}
</script>

<template>
  <form class="flex flex-col gap-3" data-testid="anomaly-form" @submit.prevent="save">
    <p class="text-[0.88rem]" data-testid="anomaly-source">
      <span class="text-muted-foreground">Value: </span>
      <span class="font-mono">{{
        source === 'override' ? 'Overridden on this sensor' : 'Default of the sensor kind'
      }}</span>
    </p>
    <div class="flex flex-wrap items-end gap-3">
      <label class="flex flex-col gap-1">
        <span class="text-[0.88rem]">Direction</span>
        <AppSelect
          v-model="draft.direction"
          :options="DIRECTIONS.map((d) => ({ value: d, label: DIRECTION_LABEL[d] }))"
          class="w-52"
          aria-label="Anomaly direction"
        />
      </label>
      <label class="flex flex-col gap-1">
        <span class="text-[0.88rem]">Sensitivity</span>
        <AppSelect
          v-model="draft.sensitivity"
          :options="SENSITIVITIES.map((s) => ({ value: s, label: SENSITIVITY_LABEL[s] }))"
          :disabled="off"
          class="w-44"
          aria-label="Anomaly sensitivity"
        />
      </label>
      <label class="flex flex-col gap-1">
        <span class="text-[0.88rem]"
          >Minimum deviation<span v-if="unit" class="text-muted-foreground">
            ({{ unit }})</span
          ></span
        >
        <AppInput
          v-model="draft.min_deviation"
          type="number"
          mono
          :min="0"
          :disabled="off"
          :invalid="submitted && !!check.errors.min_deviation"
          class="w-32"
          data-testid="anomaly-min-deviation"
        />
      </label>
      <fieldset class="flex flex-col gap-1" :disabled="off">
        <legend class="text-[0.88rem]">Persist</legend>
        <div class="flex items-center gap-1.5">
          <AppInput
            v-model="draft.persist_n"
            type="number"
            mono
            :min="1"
            :max="20"
            :invalid="submitted && !!check.errors.persist"
            class="w-16"
            data-testid="anomaly-persist-n"
          />
          <span class="text-muted-foreground">of</span>
          <AppInput
            v-model="draft.persist_m"
            type="number"
            mono
            :min="1"
            :max="20"
            :invalid="submitted && !!check.errors.persist"
            class="w-16"
            data-testid="anomaly-persist-m"
          />
          <span class="text-muted-foreground">polls</span>
        </div>
      </fieldset>
    </div>
    <p class="text-muted-foreground text-[0.85rem]">
      An anomaly starts when the polls outside the usual range reach the first number out of the
      last of the second. It is shown as a warning and never raises an alarm or sends a
      notification. The usual range is never narrower than the minimum deviation on either side.
    </p>
    <p v-if="submitted && check.errors.min_deviation" class="text-destructive" role="alert">
      {{ check.errors.min_deviation }}
    </p>
    <p v-if="submitted && check.errors.persist" class="text-destructive" role="alert">
      {{ check.errors.persist }}
    </p>
    <p v-if="error" class="text-destructive" role="alert">{{ error }}</p>
    <div class="flex flex-wrap items-center gap-2">
      <AppButton type="submit" variant="primary" :loading="busy" data-testid="anomaly-save"
        >Save anomaly settings</AppButton
      >
      <AppButton
        v-if="source === 'override'"
        :loading="busy"
        data-testid="anomaly-reset"
        @click="emit('reset')"
      >
        Reset to default
      </AppButton>
      <AppButton variant="ghost" @click="emit('cancel')">Cancel</AppButton>
    </div>
  </form>
</template>
