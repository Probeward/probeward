<script setup lang="ts">
import { computed } from 'vue'
import { api } from '@/api/client'
import type {
  Action,
  EffectiveSettings,
  NodeSettings,
  NodeSettingsResult,
  PathItem,
} from '@/api/types'
import SettingsEditor from '@/components/forms/SettingsEditor.vue'
import NodeIncidents from '@/components/alarms/NodeIncidents.vue'
import NodeMaintenance from '@/components/maintenance/NodeMaintenance.vue'
import NodeTimeline from '@/components/timeline/NodeTimeline.vue'
import NodeAccessPanel from '@/components/access/NodeAccessPanel.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { useDetail } from '@/lib/useDetail'
import { useCrumbs } from '@/stores/layout'
import { useTreeStore } from '@/stores/tree'
import { nodeKey } from '@/lib/treeModel'
import NodeChildren from './NodeChildren.vue'
import NodeHeader from './NodeHeader.vue'

// The page of a probe or a group: what it holds, its settings, its incidents and its timeline.
const props = defineProps<{ kind: 'probe' | 'group'; id: string }>()
const tree = useTreeStore()

interface Loaded {
  actions: Action[]
  node: { name: string; version: number; settings: NodeSettings }
  effective: EffectiveSettings
  path: PathItem[]
}

const { data, loading, error, reload } = useDetail<Loaded>(
  () => props.id,
  async (id) => {
    if (props.kind === 'probe') {
      const d = await api.get('/api/v1/probes/{id}', { path: { id } })
      return { actions: d.actions, node: d.probe, effective: d.effective, path: d.path }
    }
    const d = await api.get('/api/v1/groups/{id}', { path: { id } })
    return { actions: d.actions, node: d.group, effective: d.effective, path: d.path }
  },
)

const path = computed<PathItem[]>(() => data.value?.path ?? [])
useCrumbs(() => [
  { label: 'Tree', to: '/tree' },
  ...path.value.map((p, i) => ({
    label: p.name,
    to: i < path.value.length - 1 ? `/${p.node.type}s/${p.node.id}` : undefined,
  })),
])

const treeNode = computed(() => tree.node(nodeKey(props.kind, props.id)))
const target = computed(() => ({
  kind: props.kind,
  id: props.id,
  name: data.value?.node.name ?? '',
  version: data.value?.node.version ?? 0,
  asParent: { type: props.kind, id: props.id },
}))
const subject = computed(() => ({
  kind: props.kind,
  paused: Boolean(treeNode.value?.paused),
  actions: data.value?.actions ?? [],
}))

function saved(r: NodeSettingsResult) {
  if (!data.value) return
  data.value = {
    ...data.value,
    node: { ...data.value.node, settings: r.settings, version: r.version },
    effective: r.effective,
  }
}
</script>

<template>
  <div class="mx-auto flex max-w-5xl flex-col gap-4 p-6">
    <StateBlock v-if="loading" state="loading" />
    <StateBlock
      v-else-if="error && !data"
      state="error"
      :title="error.isNotFound ? 'Not found' : 'Could not load'"
      :message="error.message"
      :retry="!error.isNotFound"
      @retry="reload"
    />
    <template v-else-if="data">
      <NodeHeader
        :kind-label="kind"
        :title="data.node.name"
        :path="path"
        :subject="subject"
        :target="target"
      />
      <NodeChildren :node="treeNode" />
      <NodeMaintenance :id="id" :kind="kind" :name="data.node.name" />
      <SettingsEditor
        :id="id"
        :kind="kind"
        :name="data.node.name"
        :version="data.node.version"
        :settings="data.node.settings"
        :effective="data.effective"
        @saved="saved"
        @changed="tree.fetch()"
      />
      <NodeIncidents :node-type="kind" :node-id="id" />
      <NodeAccessPanel
        v-if="data.actions.includes('manage')"
        :id="id"
        :kind="kind"
        :name="data.node.name"
      />
      <NodeTimeline :node-type="kind" :node-id="id" />
    </template>
  </div>
</template>
