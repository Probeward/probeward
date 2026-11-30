<script setup lang="ts">
import {
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogOverlay,
  DialogPortal,
  DialogRoot,
  DialogTitle,
} from 'reka-ui'
import { X } from '@lucide/vue'

const open = defineModel<boolean>('open', { required: true })

withDefaults(
  defineProps<{
    title: string
    description?: string
    width?: 'sm' | 'md' | 'lg' | 'xl'
  }>(),
  { description: undefined, width: 'md' },
)
</script>

<template>
  <DialogRoot v-model:open="open">
    <DialogPortal>
      <DialogOverlay class="fixed inset-0 z-40 bg-black/50" />
      <DialogContent
        class="bg-popover text-popover-foreground border-border fixed top-1/2 left-1/2 z-50 flex max-h-[88vh] w-[calc(100vw-2rem)] -translate-x-1/2 -translate-y-1/2 flex-col rounded-lg border shadow-xl"
        :class="{
          'max-w-sm': width === 'sm',
          'max-w-lg': width === 'md',
          'max-w-2xl': width === 'lg',
          'max-w-5xl': width === 'xl',
        }"
      >
        <header class="border-border flex items-start justify-between gap-3 border-b px-4 py-3">
          <div class="min-w-0">
            <DialogTitle class="text-[1.1rem] font-semibold">{{ title }}</DialogTitle>
            <DialogDescription v-if="description" class="text-muted-foreground mt-0.5">
              {{ description }}
            </DialogDescription>
            <DialogDescription v-else class="sr-only">{{ title }}</DialogDescription>
          </div>
          <DialogClose
            class="text-muted-foreground hover:bg-accent hover:text-foreground -mt-1 -mr-1 rounded-md p-1.5"
            aria-label="Close"
          >
            <X class="size-4" aria-hidden="true" />
          </DialogClose>
        </header>
        <div class="min-h-0 flex-1 overflow-y-auto px-4 py-3">
          <slot />
        </div>
        <footer
          v-if="$slots.footer"
          class="border-border flex justify-end gap-2 border-t px-4 py-3"
        >
          <slot name="footer" />
        </footer>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
