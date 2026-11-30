<script setup lang="ts">
import { computed, ref } from 'vue'
import AppInput from '@/components/ui/AppInput.vue'
import { useTreeStore } from '@/stores/tree'

/**
 * Chooses one sensor from the tree by searching its device and sensor names. Used where a sensor
 * reads other sensors (a combined sensor, a business process): an id is never typed.
 */
const props = defineProps<{
  /** Sensors that cannot be chosen: the ones already chosen, and the sensor being edited. */
  exclude?: string[]
  label: string
  inputId?: string
}>()
const emit = defineEmits<{ pick: [id: string] }>()

const tree = useTreeStore()
const search = ref('')
const LIMIT = 8

const candidates = computed(() => {
  const q = search.value.trim().toLowerCase()
  const skip = new Set(props.exclude ?? [])
  const out: { id: string; label: string; kind: string }[] = []
  for (const n of tree.built?.byKey.values() ?? []) {
    if (n.kind !== 'sensor' || skip.has(n.id)) continue
    const dev = n.parentKey ? tree.built?.byKey.get(n.parentKey) : undefined
    const label = `${dev?.name ?? '?'} / ${n.name}`
    if (q && !`${label} ${n.data.kind}`.toLowerCase().includes(q)) continue
    out.push({ id: n.id, label, kind: n.data.kind })
    if (out.length >= LIMIT) break
  }
  return out
})

function pick(id: string) {
  emit('pick', id)
  search.value = ''
}
</script>

<template>
  <div
    class="border-border flex flex-col gap-1.5 rounded-md border p-2"
    data-testid="sensor-picker"
  >
    <label :for="inputId" class="text-[0.92rem] font-medium">{{ label }}</label>
    <AppInput
      :id="inputId"
      v-model="search"
      placeholder="Search by device, sensor or kind"
      autocomplete="off"
    />
    <ul class="flex flex-col">
      <li v-for="c in candidates" :key="c.id">
        <button
          type="button"
          class="hover:bg-accent flex w-full items-baseline gap-2 rounded px-2 py-1 text-left"
          :data-testid="`pick-${c.id}`"
          @click="pick(c.id)"
        >
          <span>{{ c.label }}</span>
          <span class="text-muted-foreground font-mono text-[0.85rem]">{{ c.kind }}</span>
        </button>
      </li>
      <li v-if="candidates.length === 0" class="text-muted-foreground px-2 py-1">
        No matching sensors.
      </li>
    </ul>
  </div>
</template>
