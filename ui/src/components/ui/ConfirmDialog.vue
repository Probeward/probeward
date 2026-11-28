<script setup lang="ts">
import { computed } from 'vue'
import { useConfirmStore } from '@/stores/confirm'
import AppButton from './AppButton.vue'
import AppDialog from './AppDialog.vue'

const confirm = useConfirmStore()
const open = computed({
  get: () => confirm.request !== null,
  set: (v) => {
    if (!v) confirm.answer(false)
  },
})
</script>

<template>
  <AppDialog v-model:open="open" :title="confirm.request?.title ?? ''" width="sm">
    <p v-if="confirm.request?.message">{{ confirm.request.message }}</p>
    <ul v-if="confirm.request?.details?.length" class="mt-2 list-disc pl-5">
      <li v-for="d in confirm.request.details" :key="d">{{ d }}</li>
    </ul>
    <template #footer>
      <AppButton @click="confirm.answer(false)">Cancel</AppButton>
      <AppButton
        :variant="confirm.request?.destructive ? 'destructive' : 'primary'"
        @click="confirm.answer(true)"
      >
        {{ confirm.request?.confirmLabel ?? 'Confirm' }}
      </AppButton>
    </template>
  </AppDialog>
</template>
