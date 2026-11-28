<script setup lang="ts">
import { onMounted, watch } from 'vue'
import { api } from '@/api/client'
import type { NodeKind } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { usePaged } from '@/lib/usePaged'
import { useAlarmsStore } from '@/stores/alarms'
import TimelineList from './TimelineList.vue'

// A node's subtree, or (with `incidentId`) one incident's own entries.
const props = defineProps<{
  nodeType?: NodeKind
  nodeId?: string
  incidentId?: string
  limit?: number
  title?: string
}>()

const alarms = useAlarmsStore()
const paged = usePaged((cursor) =>
  api.get('/api/v1/timeline', {
    query: props.incidentId
      ? { incident_id: props.incidentId, limit: props.limit ?? 50, cursor }
      : { node_type: props.nodeType, node_id: props.nodeId, limit: props.limit ?? 15, cursor },
  }),
)

onMounted(paged.load)
watch(() => [props.nodeType, props.nodeId, props.incidentId], paged.load)
watch(() => alarms.changeTick, paged.load)
</script>

<template>
  <section class="bg-card border-border rounded-lg border">
    <header class="border-border border-b px-4 py-2.5">
      <h2 class="font-label">{{ title ?? 'Recent timeline' }}</h2>
    </header>
    <StateBlock v-if="paged.loading.value" state="loading" />
    <StateBlock
      v-else-if="paged.error.value && !paged.items.value.length"
      state="error"
      :message="paged.error.value.message"
      @retry="paged.load"
    />
    <p
      v-else-if="paged.items.value.length === 0"
      class="text-muted-foreground px-4 py-6 text-center"
    >
      Nothing has happened here yet.
    </p>
    <template v-else>
      <TimelineList :entries="paged.items.value" />
      <div v-if="paged.cursor.value" class="border-border border-t p-2 text-center">
        <AppButton size="sm" variant="ghost" :loading="paged.loadingMore.value" @click="paged.more"
          >Load older</AppButton
        >
      </div>
    </template>
  </section>
</template>
