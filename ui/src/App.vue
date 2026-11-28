<script setup lang="ts">
import { RouterView } from 'vue-router'
import { TooltipProvider } from 'reka-ui'
import ConfirmDialog from '@/components/ui/ConfirmDialog.vue'
import Toaster from '@/components/ui/Toaster.vue'
</script>

<template>
  <TooltipProvider :delay-duration="400">
    <RouterView />
    <ConfirmDialog />
    <Toaster />
  </TooltipProvider>
</template>
