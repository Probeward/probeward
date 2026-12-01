<script setup lang="ts">
import CommunityLinks from '@/components/shell/CommunityLinks.vue'
import ThemeToggle from '@/components/shell/ThemeToggle.vue'

defineProps<{ title: string; subtitle?: string }>()
</script>

<template>
  <div class="bg-background flex min-h-screen flex-col items-center justify-center gap-4 p-4">
    <div class="absolute top-3 right-3"><ThemeToggle /></div>
    <div class="flex items-center gap-2">
      <img src="/favicon.svg" alt="" class="size-6" />
      <span class="text-[1.2rem] font-semibold tracking-tight">Probeward</span>
    </div>
    <main class="bg-card border-border w-full max-w-sm rounded-lg border p-5 shadow-sm">
      <h1 class="text-[1.25rem] font-semibold">{{ title }}</h1>
      <p v-if="subtitle" class="text-muted-foreground mt-1">{{ subtitle }}</p>
      <div class="mt-4"><slot /></div>
    </main>
    <CommunityLinks variant="inline" />
  </div>
</template>
