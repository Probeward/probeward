<script setup lang="ts" generic="T extends string | number">
// A native select: it is accessible and keyboard-complete by itself, and the option popup is
// pinned to the theme in tokens.css.
export interface Option<V> {
  value: V
  label: string
  disabled?: boolean
}

const model = defineModel<T>()

defineProps<{
  options: Option<T>[]
  id?: string
  invalid?: boolean
  disabled?: boolean
  placeholder?: string
  ariaLabel?: string
}>()
</script>

<template>
  <select
    :id="id"
    v-model="model"
    :disabled="disabled"
    :aria-label="ariaLabel"
    :aria-invalid="invalid || undefined"
    class="border-input bg-background h-7.5 w-full min-w-0 rounded-md border px-2 transition-colors disabled:opacity-50 aria-invalid:border-destructive"
  >
    <option v-if="placeholder" value="" disabled>{{ placeholder }}</option>
    <option v-for="o in options" :key="String(o.value)" :value="o.value" :disabled="o.disabled">
      {{ o.label }}
    </option>
  </select>
</template>
