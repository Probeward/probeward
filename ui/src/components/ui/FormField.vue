<script setup lang="ts">
import { computed, useId } from 'vue'

const props = defineProps<{
  label: string
  hint?: string
  error?: string | null
  required?: boolean
}>()

const id = useId()
const hintId = computed(() => `${id}-hint`)
const errorId = computed(() => `${id}-error`)
defineSlots<{
  default(props: { id: string; invalid: boolean; describedby: string | undefined }): unknown
}>()
const describedby = computed(
  () =>
    [props.error ? errorId.value : null, props.hint ? hintId.value : null]
      .filter(Boolean)
      .join(' ') || undefined,
)
</script>

<template>
  <div class="flex flex-col gap-1">
    <label :for="id" class="text-[0.92rem] font-medium">
      {{ label }}<span v-if="required" class="text-muted-foreground" aria-hidden="true"> *</span>
    </label>
    <slot :id="id" :invalid="Boolean(error)" :describedby="describedby" />
    <p v-if="error" :id="errorId" class="text-destructive text-[0.92rem]" role="alert">
      {{ error }}
    </p>
    <p v-if="hint" :id="hintId" class="text-muted-foreground text-[0.92rem]">{{ hint }}</p>
  </div>
</template>
