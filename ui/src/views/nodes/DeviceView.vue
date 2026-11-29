<script setup lang="ts">
import { computed } from 'vue'
import { api } from '@/api/client'
import type { NodeSettingsResult } from '@/api/types'
import DependenciesCard from '@/components/forms/DependenciesCard.vue'
import NodeAccessPanel from '@/components/access/NodeAccessPanel.vue'
import SettingsEditor from '@/components/forms/SettingsEditor.vue'
import NodeIncidents from '@/components/alarms/NodeIncidents.vue'
import NodeMaintenance from '@/components/maintenance/NodeMaintenance.vue'
import NodeHeader from '@/components/nodes/NodeHeader.vue'
import SensorTable from '@/components/nodes/SensorTable.vue'
import LevelBadge from '@/components/status/LevelBadge.vue'
import NodeTimeline from '@/components/timeline/NodeTimeline.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { discoveryOrigin } from '@/lib/discovery'
import { useDetail } from '@/lib/useDetail'
import { worstLevel } from '@/lib/status'
import { nodeKey } from '@/lib/treeModel'
import { useCrumbs } from '@/stores/layout'
import { useTreeStore } from '@/stores/tree'

const props = defineProps<{ id: string }>()
const tree = useTreeStore()

const { data, loading, error, reload } = useDetail(
  () => props.id,
  (id) => api.get('/api/v1/devices/{id}', { path: { id } }),
)

useCrumbs(() => [
  { label: 'Tree', to: '/tree' },
  ...(data.value?.path ?? []).map((p, i, all) => ({
    label: p.name,
    to: i < all.length - 1 ? `/${p.node.type}s/${p.node.id}` : undefined,
  })),
])

const treeNode = computed(() => tree.node(nodeKey('device', props.id)))
const worst = computed(() => (treeNode.value ? worstLevel(treeNode.value.counts) : null))
const target = computed(() => ({
  kind: 'device' as const,
  id: props.id,
  name: data.value?.device.name ?? '',
  version: data.value?.device.version ?? 0,
}))
const sensors = computed(() =>
  (treeNode.value?.children ?? [])
    .filter((c) => c.kind === 'sensor')
    .map((c) => ({ id: c.id, name: c.name })),
)

/** A dependency or master check changed: reload this page and the tree. */
function refresh() {
  void reload()
  void tree.fetch()
}

function saved(r: NodeSettingsResult) {
  if (!data.value) return
  data.value = {
    ...data.value,
    device: { ...data.value.device, settings: r.settings, version: r.version },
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
      :title="error.isNotFound ? 'Device not found' : 'Could not load the device'"
      :message="error.message"
      :retry="!error.isNotFound"
      @retry="reload"
    />
    <template v-else-if="data">
      <NodeHeader
        kind-label="device"
        :title="data.device.name"
        :path="data.path"
        :subject="{
          kind: 'device',
          paused: Boolean(treeNode?.paused),
          actions: data.actions,
          discoverable: discoveryOrigin(tree.built, id) !== null,
        }"
        :target="target"
      />
      <div class="flex flex-wrap items-center gap-x-5 gap-y-1">
        <LevelBadge v-if="worst" :level="worst" />
        <span class="font-mono">{{ data.device.address }}</span>
        <span v-if="data.device.hostname" class="text-muted-foreground font-mono">{{
          data.device.hostname
        }}</span>
        <span
          v-if="data.device.protocol"
          class="border-border text-muted-foreground rounded border px-1 font-mono text-[0.78rem] uppercase"
          data-testid="protocol-badge"
        >
          {{ data.device.protocol }}
        </span>
        <span v-if="data.device.protocol === 'icmp'" class="text-muted-foreground"
          >reachability only</span
        >
        <span v-if="data.device.template_id" class="text-muted-foreground text-[0.88rem]">
          template {{ data.device.template_id }} {{ data.device.template_version }}
        </span>
      </div>
      <SensorTable :device="treeNode" />
      <NodeMaintenance :id="id" kind="device" :name="data.device.name" />
      <NodeIncidents node-type="device" :node-id="id" />
      <DependenciesCard
        :dependent="{ type: 'device', id }"
        :dependencies="data.dependencies"
        :device="data.device"
        :device-id="id"
        :device-sensors="sensors"
        @changed="refresh"
      />
      <SettingsEditor
        :id="id"
        kind="device"
        :name="data.device.name"
        :version="data.device.version"
        :settings="data.device.settings"
        :effective="data.effective"
        @saved="saved"
        @changed="tree.fetch()"
      />
      <NodeAccessPanel
        v-if="data.actions.includes('manage')"
        :id="id"
        kind="device"
        :name="data.device.name"
      />
      <NodeTimeline node-type="device" :node-id="id" />
    </template>
  </div>
</template>
