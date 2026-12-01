<script setup lang="ts">
import { BookOpen, LifeBuoy, MessagesSquare, Users } from '@lucide/vue'
import { COMMUNITY_LINKS } from '@/lib/communityLinks'

// `inline` is the row under the login form; `sidebar` is the list above the collapse button, down
// to icons when the sidebar is collapsed.
const props = defineProps<{ variant: 'inline' | 'sidebar'; collapsed?: boolean }>()

const ICONS = { docs: BookOpen, support: LifeBuoy, reddit: Users, discord: MessagesSquare }
const links = COMMUNITY_LINKS.map((l) => ({ ...l, icon: ICONS[l.key] }))
const iconsOnly = () => props.variant === 'sidebar' && props.collapsed
</script>

<template>
  <nav
    v-if="variant === 'inline'"
    aria-label="Help and community"
    class="text-muted-foreground flex flex-wrap items-center justify-center gap-x-4 gap-y-1 text-[0.88rem]"
    data-testid="community-links"
  >
    <a
      v-for="l in links"
      :key="l.key"
      :href="l.href"
      target="_blank"
      rel="noopener noreferrer"
      class="hover:text-foreground inline-flex items-center gap-1.5 underline-offset-2 hover:underline"
      :data-testid="`community-${l.key}`"
    >
      <component :is="l.icon" class="size-3.5" aria-hidden="true" />{{ l.label }}
    </a>
  </nav>
  <nav
    v-else
    aria-label="Help and community"
    class="border-sidebar-border space-y-0.5 border-t p-2"
    data-testid="community-links"
  >
    <a
      v-for="l in links"
      :key="l.key"
      :href="l.href"
      target="_blank"
      rel="noopener noreferrer"
      class="text-muted-foreground hover:bg-sidebar-accent hover:text-foreground flex items-center gap-2.5 rounded-md px-2.5 py-1.5"
      :title="iconsOnly() ? l.label : undefined"
      :data-testid="`community-${l.key}`"
    >
      <component :is="l.icon" class="size-4 shrink-0" aria-hidden="true" />
      <span v-if="!iconsOnly()">{{ l.label }}</span>
      <span v-else class="sr-only">{{ l.label }}</span>
    </a>
  </nav>
</template>
