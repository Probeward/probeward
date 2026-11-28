<script setup lang="ts">
import { CircleAlert } from '@lucide/vue'

defineProps<{ message?: string | null }>()
</script>

<template>
  <p
    v-if="message"
    class="border-destructive/40 bg-destructive/10 flex items-start gap-2 rounded-md border px-3 py-2"
    role="alert"
  >
    <CircleAlert class="text-destructive mt-0.5 size-4 shrink-0" aria-hidden="true" />
    <span>{{ message }}</span>
  </p>
</template>
