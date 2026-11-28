<script setup lang="ts">
import { computed } from 'vue'
import { LoaderCircle } from '@lucide/vue'

const props = withDefaults(
  defineProps<{
    variant?: 'primary' | 'secondary' | 'ghost' | 'destructive'
    size?: 'sm' | 'md'
    type?: 'button' | 'submit'
    loading?: boolean
    disabled?: boolean
  }>(),
  { variant: 'secondary', size: 'md', type: 'button', loading: false, disabled: false },
)

const classes = computed(() => [
  'inline-flex items-center justify-center gap-1.5 rounded-md border font-medium whitespace-nowrap transition-colors',
  'disabled:pointer-events-none disabled:opacity-50',
  props.size === 'sm' ? 'h-6 px-2 text-[0.92rem]' : 'h-7.5 px-3',
  {
    primary: 'border-transparent bg-primary text-primary-foreground hover:bg-primary/90',
    secondary: 'border-input bg-secondary text-secondary-foreground hover:bg-accent',
    ghost: 'border-transparent bg-transparent text-foreground hover:bg-accent',
    destructive:
      'border-transparent bg-destructive text-destructive-foreground hover:bg-destructive/90',
  }[props.variant],
])
</script>

<template>
  <button :type="type" :class="classes" :disabled="disabled || loading" :aria-busy="loading">
    <LoaderCircle v-if="loading" class="size-3.5 animate-spin" aria-hidden="true" />
    <slot />
  </button>
</template>
