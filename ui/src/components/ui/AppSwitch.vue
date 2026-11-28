<script setup lang="ts">
import { SwitchRoot, SwitchThumb } from 'reka-ui'

const model = defineModel<boolean>({ default: false })
defineProps<{ id?: string; ariaLabel?: string; disabled?: boolean }>()
</script>

<template>
  <SwitchRoot
    :id="id"
    v-model="model"
    :disabled="disabled"
    :aria-label="ariaLabel"
    class="border-input bg-muted data-[state=checked]:bg-primary relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors disabled:opacity-50"
  >
    <SwitchThumb
      class="bg-foreground data-[state=checked]:bg-primary-foreground block size-3.5 translate-x-0.5 rounded-full transition-transform data-[state=checked]:translate-x-[1.1rem]"
    />
  </SwitchRoot>
</template>
