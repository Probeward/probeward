<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Plus, Wrench } from '@lucide/vue'
import { ApiError } from '@/api/client'
import MaintenanceDialog from '@/components/dialogs/MaintenanceDialog.vue'
import WindowList from '@/components/maintenance/WindowList.vue'
import AppButton from '@/components/ui/AppButton.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { useCrumbs } from '@/stores/layout'
import { useMaintenanceStore } from '@/stores/maintenance'
import { useTreeStore } from '@/stores/tree'

const maintenance = useMaintenanceStore()
const tree = useTreeStore()
const error = ref<ApiError | null>(null)
const creating = ref(false)

useCrumbs(() => [{ label: 'Maintenance' }])

async function load() {
  try {
    await maintenance.fetch()
    error.value = null
  } catch (e) {
    error.value = e instanceof ApiError ? e : null
  }
}
onMounted(load)

const active = computed(() => maintenance.windows.filter((w) => w.active))
const upcoming = computed(() =>
  maintenance.windows.filter((w) => !w.active && w.upcoming.length > 0),
)
const finished = computed(() =>
  maintenance.windows.filter((w) => !w.active && w.upcoming.length === 0),
)
</script>

<template>
  <div class="mx-auto flex max-w-5xl flex-col gap-4 p-6">
    <div class="flex items-start justify-between gap-4">
      <div>
        <h1 class="text-[1.35rem] font-semibold">Maintenance</h1>
        <p class="text-muted-foreground max-w-prose">
          While a window is in force, everything below its node keeps being polled but no incident
          opens and nobody is notified. An incident already open stays open with its reminders held.
        </p>
      </div>
      <AppButton
        v-if="tree.mayAnywhere('configure')"
        variant="primary"
        data-testid="add-maintenance"
        @click="creating = true"
      >
        <Plus class="size-3.5" aria-hidden="true" /> Schedule maintenance
      </AppButton>
    </div>

    <StateBlock v-if="!maintenance.loaded && !error" state="loading" />
    <StateBlock v-else-if="error" state="error" :message="error.message" @retry="load" />
    <div
      v-else-if="maintenance.windows.length === 0"
      class="bg-card border-border flex flex-col items-center gap-2 rounded-lg border px-6 py-10 text-center"
      data-testid="maintenance-empty"
    >
      <Wrench class="text-muted-foreground size-6" aria-hidden="true" />
      <p class="font-medium">No maintenance windows</p>
      <p class="text-muted-foreground max-w-prose">
        Schedule one before planned work so nobody is paged for it, or open a device and use
        "Maintenance" there.
      </p>
    </div>
    <template v-else>
      <section v-if="active.length" class="flex flex-col gap-2" data-testid="maintenance-now">
        <h2 class="font-label">In force now</h2>
        <WindowList :windows="active" show-node />
      </section>
      <section v-if="upcoming.length" class="flex flex-col gap-2">
        <h2 class="font-label">Coming up</h2>
        <WindowList :windows="upcoming" show-node />
      </section>
      <section v-if="finished.length" class="flex flex-col gap-2">
        <h2 class="font-label">Finished</h2>
        <WindowList :windows="finished" show-node />
      </section>
    </template>

    <MaintenanceDialog v-if="creating" @close="creating = false" />
  </div>
</template>
