<script setup lang="ts">
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import { Ellipsis } from '@lucide/vue'
import type { PathItem } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import NodeMenu from '@/components/tree/NodeMenu.vue'
import { actionsFor, type ActionId, type ActionSubject } from '@/lib/nodeActions'
import { useNodeActions, type ActionTarget } from '@/lib/useNodeActions'
import { useSessionStore } from '@/stores/session'

const props = defineProps<{
  kindLabel: string
  title: string
  path: PathItem[]
  subject: ActionSubject
  target: ActionTarget
}>()

const session = useSessionStore()
const actions = useNodeActions()
// Opening is always offered; the menu is worth showing only when there is more.
const canAct = computed(
  () => actionsFor(props.subject, props.subject.actions, session.globalActions).length > 1,
)

function run(a: ActionId) {
  void actions.run(a, props.target)
}
</script>

<template>
  <header class="flex flex-wrap items-start justify-between gap-3">
    <div class="min-w-0">
      <p class="font-label">{{ kindLabel }}</p>
      <h1 class="truncate text-[1.35rem] leading-tight font-semibold" data-testid="node-title">
        {{ title }}
      </h1>
      <p
        v-if="path.length > 1"
        class="text-muted-foreground mt-0.5 flex flex-wrap items-center gap-1 text-[0.9rem]"
      >
        <template v-for="(p, i) in path.slice(0, -1)" :key="p.node.id">
          <RouterLink
            :to="{ name: p.node.type, params: { id: p.node.id } }"
            class="hover:text-foreground hover:underline"
            >{{ p.name }}</RouterLink
          >
          <span v-if="i < path.length - 2" aria-hidden="true">/</span>
        </template>
      </p>
    </div>
    <div class="flex items-center gap-2">
      <slot name="actions" />
      <NodeMenu v-if="canAct" mode="button" :subject="subject" :label="title" @select="run">
        <Ellipsis />
      </NodeMenu>
      <AppButton v-else size="sm" disabled>Read-only</AppButton>
    </div>
  </header>
</template>
