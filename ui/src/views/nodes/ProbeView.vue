<script setup lang="ts">
import ContainerPage from '@/components/nodes/ContainerPage.vue'

defineProps<{ id: string }>()
</script>

<template>
  <ContainerPage :id="id" kind="probe" />
</template>
