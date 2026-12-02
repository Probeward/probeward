<script setup lang="ts">
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import { Folder, Server } from '@lucide/vue'
import Glyph from '@/components/status/Glyph.vue'
import LevelBadge from '@/components/status/LevelBadge.vue'
import { LEVEL_PRESENT, worstLevel } from '@/lib/status'
import type { TreeNode } from '@/lib/treeModel'

const props = defineProps<{ node: TreeNode | undefined }>()
const children = computed(() => (props.node?.children ?? []).filter((c) => c.kind !== 'sensor'))
const levels = ['down', 'failure', 'warning', 'anomaly', 'unknown', 'up'] as const
</script>

<template>
  <section class="bg-card border-border rounded-lg border" data-testid="children">
    <header class="border-border border-b px-4 py-2.5"><h2 class="font-label">Contents</h2></header>
    <p v-if="children.length === 0" class="text-muted-foreground px-4 py-6 text-center">
      Nothing here yet. Add a group or a device from the menu above.
    </p>
    <ul v-else class="divide-border divide-y">
      <li v-for="c in children" :key="c.key" class="flex items-center gap-3 px-4 py-2">
        <component
          :is="c.kind === 'group' ? Folder : Server"
          class="text-muted-foreground size-3.5"
          aria-hidden="true"
        />
        <RouterLink
          :to="{ name: c.kind, params: { id: c.id } }"
          class="min-w-0 flex-1 truncate font-medium hover:underline"
        >
          {{ c.name }}
        </RouterLink>
        <span v-if="c.kind === 'device'" class="text-muted-foreground font-mono text-[0.88rem]">{{
          c.data.address
        }}</span>
        <LevelBadge v-if="worstLevel(c.counts)" :level="worstLevel(c.counts)!" />
        <span v-else class="text-muted-foreground">No sensors</span>
        <span class="flex gap-2 font-mono text-[0.85rem]">
          <template v-for="l in levels" :key="l">
            <span
              v-if="c.counts[l]"
              class="inline-flex items-center gap-0.5"
              :style="{ color: LEVEL_PRESENT[l].colour }"
              :title="`${c.counts[l]} ${LEVEL_PRESENT[l].label}`"
            >
              <Glyph
                :name="LEVEL_PRESENT[l].glyph"
                :colour="LEVEL_PRESENT[l].colour"
                class="!size-3"
              />{{ c.counts[l] }}<span class="sr-only"> {{ LEVEL_PRESENT[l].label }}</span>
            </span>
          </template>
        </span>
      </li>
    </ul>
  </section>
</template>
