<script setup lang="ts">
import { computed, ref } from 'vue'
import { Wrench } from '@lucide/vue'
import type { NodeKind } from '@/api/types'
import MaintenanceDialog from '@/components/dialogs/MaintenanceDialog.vue'
import AppButton from '@/components/ui/AppButton.vue'
import { useMaintenanceStore } from '@/stores/maintenance'
import { useTreeStore } from '@/stores/tree'
import WindowList from './WindowList.vue'

// The maintenance windows attached to one node, with a button to add one there.
const props = defineProps<{ kind: NodeKind; id: string; name: string }>()

const maintenance = useMaintenanceStore()
const tree = useTreeStore()
const creating = ref(false)

// Finished one-off windows are history; the Maintenance view lists them.
const windows = computed(() =>
  maintenance.on(props.kind, props.id).filter((w) => w.active || w.upcoming.length > 0),
)
</script>

<template>
  <section class="bg-card border-border rounded-lg border" data-testid="node-maintenance">
    <header class="border-border flex items-center justify-between border-b px-4 py-2.5">
      <h2 class="font-label">Maintenance</h2>
      <AppButton
        v-if="tree.may(kind, id, 'configure')"
        size="sm"
        data-testid="node-add-maintenance"
        @click="creating = true"
      >
        <Wrench class="size-3.5" aria-hidden="true" /> Maintenance...
      </AppButton>
    </header>
    <div class="p-3">
      <p v-if="windows.length === 0" class="text-muted-foreground px-1">
        No maintenance windows on this {{ kind }}. Windows on a parent apply here too.
      </p>
      <WindowList v-else :windows="windows" />
    </div>
    <MaintenanceDialog v-if="creating" :node="{ type: kind, id, name }" @close="creating = false" />
  </section>
</template>
