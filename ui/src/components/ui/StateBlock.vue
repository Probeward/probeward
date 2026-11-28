<script setup lang="ts">
import { LoaderCircle, CircleAlert } from '@lucide/vue'
import AppButton from './AppButton.vue'

// One shape for loading, error and empty states so every page behaves the same.
withDefaults(
  defineProps<{
    state: 'loading' | 'error' | 'empty'
    title?: string
    message?: string
    retry?: boolean
  }>(),
  { title: undefined, message: undefined, retry: true },
)
defineEmits<{ retry: [] }>()
</script>

<template>
  <div
    class="text-muted-foreground flex flex-col items-center justify-center gap-2 px-6 py-10 text-center"
    :role="state === 'error' ? 'alert' : 'status'"
  >
    <LoaderCircle v-if="state === 'loading'" class="size-5 animate-spin" aria-hidden="true" />
    <CircleAlert v-else-if="state === 'error'" class="text-destructive size-5" aria-hidden="true" />
    <p v-if="title || state === 'loading'" class="text-foreground font-medium">
      {{ title ?? 'Loading' }}
    </p>
    <p v-if="message" class="max-w-prose">{{ message }}</p>
    <div v-if="state === 'error' && retry" class="mt-1">
      <AppButton size="sm" @click="$emit('retry')">Try again</AppButton>
    </div>
    <slot />
  </div>
</template>
