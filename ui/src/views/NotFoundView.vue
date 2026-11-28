<script setup lang="ts">
import { RouterLink } from 'vue-router'
import { useCrumbs } from '@/stores/layout'

useCrumbs(() => [{ label: 'Not found' }])
</script>

<template>
  <div class="p-8">
    <h1 class="text-[1.25rem] font-semibold">This page does not exist</h1>
    <p class="text-muted-foreground mt-1">
      The address may be mistyped, or the thing it pointed to was deleted.
      <RouterLink to="/tree" class="text-foreground underline underline-offset-2"
        >Go to the tree</RouterLink
      >
    </p>
  </div>
</template>
