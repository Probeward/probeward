<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import { api } from '@/api/client'
import type { Incident, NodeKind } from '@/api/types'
import StateBlock from '@/components/ui/StateBlock.vue'
import { useAlarmsStore } from '@/stores/alarms'
import IncidentTable from './IncidentTable.vue'

const props = defineProps<{ nodeType: NodeKind; nodeId: string }>()
const alarms = useAlarmsStore()
const open = ref<Incident[]>([])
const loading = ref(true)
const error = ref('')

async function load() {
  try {
    const page = await api.get('/api/v1/incidents', {
      query: { state: 'open', node_type: props.nodeType, node_id: props.nodeId, limit: 50 },
    })
    open.value = page.items
    error.value = ''
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Could not load incidents.'
  } finally {
    loading.value = false
  }
}

onMounted(load)
watch(() => [props.nodeType, props.nodeId], load)
watch(() => alarms.changeTick, load)
</script>

<template>
  <section class="bg-card border-border rounded-lg border" data-testid="node-incidents">
    <header class="border-border border-b px-4 py-2.5">
      <h2 class="font-label">Open incidents</h2>
    </header>
    <StateBlock v-if="loading" state="loading" />
    <StateBlock v-else-if="error" state="error" :message="error" @retry="load" />
    <p v-else-if="open.length === 0" class="text-muted-foreground px-4 py-6 text-center">
      No open incidents.
    </p>
    <IncidentTable v-else :incidents="open" />
  </section>
</template>
