<script setup lang="ts">
import { computed } from 'vue'
import { Moon, Rows2, Rows3, Sun } from '@lucide/vue'
import { useThemeStore } from '@/stores/theme'

const theme = useThemeStore()
const dark = computed(() => theme.theme === 'dark')
const compact = computed(() => theme.density === 'compact')
const btn =
  'text-muted-foreground hover:bg-accent hover:text-foreground inline-flex size-7 items-center justify-center rounded-md'
</script>

<template>
  <div class="flex items-center gap-0.5">
    <button
      :class="btn"
      :aria-pressed="compact"
      :aria-label="compact ? 'Use comfortable density' : 'Use compact density'"
      :title="compact ? 'Density: compact' : 'Density: comfortable'"
      data-testid="density-toggle"
      @click="theme.setDensity(compact ? 'comfortable' : 'compact')"
    >
      <Rows3 v-if="compact" class="size-4" aria-hidden="true" />
      <Rows2 v-else class="size-4" aria-hidden="true" />
    </button>
    <button
      :class="btn"
      :aria-label="dark ? 'Switch to the light theme' : 'Switch to the dark theme'"
      :title="dark ? 'Switch to the light theme' : 'Switch to the dark theme'"
      data-testid="theme-toggle"
      :data-theme="theme.theme"
      @click="theme.toggle()"
    >
      <Sun v-if="dark" class="size-4" aria-hidden="true" />
      <Moon v-else class="size-4" aria-hidden="true" />
    </button>
  </div>
</template>
