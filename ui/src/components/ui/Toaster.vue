<script setup lang="ts">
import { CircleAlert, CircleCheck, Info, X } from '@lucide/vue'
import { useToastStore } from '@/stores/toast'

const toasts = useToastStore()
</script>

<template>
  <div
    class="pointer-events-none fixed right-4 bottom-4 z-[60] flex w-[min(24rem,calc(100vw-2rem))] flex-col gap-2"
    role="region"
    aria-label="Notifications"
  >
    <div
      v-for="t in toasts.items"
      :key="t.id"
      class="bg-popover border-border pointer-events-auto flex items-start gap-2 rounded-md border px-3 py-2 shadow-lg"
      :role="t.tone === 'error' ? 'alert' : 'status'"
    >
      <CircleAlert
        v-if="t.tone === 'error'"
        class="text-destructive mt-0.5 size-4 shrink-0"
        aria-hidden="true"
      />
      <CircleCheck
        v-else-if="t.tone === 'success'"
        class="text-success mt-0.5 size-4 shrink-0"
        aria-hidden="true"
      />
      <Info v-else class="text-info mt-0.5 size-4 shrink-0" aria-hidden="true" />
      <p class="min-w-0 flex-1 break-words">{{ t.text }}</p>
      <button
        class="text-muted-foreground hover:text-foreground -mr-1 rounded p-0.5"
        aria-label="Dismiss"
        @click="toasts.dismiss(t.id)"
      >
        <X class="size-3.5" aria-hidden="true" />
      </button>
    </div>
  </div>
</template>
