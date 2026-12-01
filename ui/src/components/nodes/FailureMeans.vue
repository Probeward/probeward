<script setup lang="ts">
import { ref } from 'vue'
import { ChevronRight } from '@lucide/vue'
import { CollapsibleContent, CollapsibleRoot, CollapsibleTrigger } from 'reka-ui'

// What a failure of this kind means, and what the kind reads. Closed at first: it is reference
// text, and open it pushes the channels and graphs below the fold.
defineProps<{ failureMeans: string; description: string }>()

const open = ref(false)
</script>

<template>
  <CollapsibleRoot
    v-model:open="open"
    class="bg-card border-border rounded-lg border"
    data-testid="failure-means"
  >
    <h2 class="font-label">
      <CollapsibleTrigger
        class="hover:bg-accent/50 flex w-full items-center gap-1.5 rounded-lg px-4 py-3 text-left"
        data-testid="failure-means-toggle"
      >
        <ChevronRight
          class="size-3.5 shrink-0 transition-transform"
          :class="{ 'rotate-90': open }"
          aria-hidden="true"
        />
        What a failure means
      </CollapsibleTrigger>
    </h2>
    <CollapsibleContent class="px-4 pb-4" data-testid="failure-means-body">
      <p>{{ failureMeans }}</p>
      <p class="text-muted-foreground mt-1">{{ description }}</p>
    </CollapsibleContent>
  </CollapsibleRoot>
</template>
