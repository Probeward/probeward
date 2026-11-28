<script setup lang="ts">
const model = defineModel<string | number>({ default: '' })

defineProps<{
  id?: string
  type?: string
  placeholder?: string
  invalid?: boolean
  mono?: boolean
  autocomplete?: string
  disabled?: boolean
  min?: number
  max?: number
  ariaDescribedby?: string
}>()
</script>

<template>
  <input
    :id="id"
    v-model="model"
    :type="type ?? 'text'"
    :placeholder="placeholder"
    :autocomplete="autocomplete"
    :disabled="disabled"
    :min="min"
    :max="max"
    :aria-invalid="invalid || undefined"
    :aria-describedby="ariaDescribedby"
    class="border-input bg-background placeholder:text-muted-foreground h-7.5 w-full min-w-0 rounded-md border px-2.5 transition-colors disabled:opacity-50 aria-invalid:border-destructive"
    :class="mono ? 'font-mono text-[0.92rem]' : ''"
  />
</template>
