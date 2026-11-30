<script setup lang="ts">
import { computed } from 'vue'
import {
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuPortal,
  ContextMenuRoot,
  ContextMenuSeparator,
  ContextMenuTrigger,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuPortal,
  DropdownMenuRoot,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from 'reka-ui'
import {
  ArrowRight,
  Download,
  Ellipsis,
  FileUp,
  FlaskConical,
  FolderPlus,
  Move,
  Pause,
  Play,
  Plus,
  Radar,
  RefreshCw,
  Server,
  Trash2,
  Upload,
  UserCheck,
} from '@lucide/vue'
import { actionsFor, type ActionId, type ActionSubject } from '@/lib/nodeActions'
import { useSessionStore } from '@/stores/session'

// One menu for a node, shown from a button or from a right click on the row it wraps.
const props = defineProps<{
  subject: ActionSubject
  label: string
  /** `button` shows the ellipsis trigger; `context` wraps the default slot in a context menu. */
  mode: 'button' | 'context'
  /** The menu is on the node's own page, which has nothing to open. */
  onPage?: boolean
}>()
// `open` lets a caller put the focus back where it was when the menu closes.
const emit = defineEmits<{ select: [action: ActionId]; open: [open: boolean] }>()

const ICONS = {
  ArrowRight,
  Download,
  FileUp,
  FlaskConical,
  FolderPlus,
  Move,
  Pause,
  Play,
  Plus,
  Radar,
  RefreshCw,
  Server,
  Trash2,
  Upload,
  UserCheck,
}

const session = useSessionStore()
const items = computed(() =>
  actionsFor(props.subject, props.subject.actions, session.globalActions).filter(
    (it) => !(props.onPage && it.id === 'open'),
  ),
)
const itemClass =
  'data-[highlighted]:bg-accent flex cursor-pointer items-center gap-2 rounded px-2 py-1.5 outline-none data-[disabled]:opacity-50'
const contentClass =
  'bg-popover text-popover-foreground border-border z-50 min-w-44 rounded-md border p-1 shadow-lg'
</script>

<template>
  <DropdownMenuRoot v-if="mode === 'button'">
    <DropdownMenuTrigger
      class="text-muted-foreground hover:bg-accent hover:text-foreground inline-flex size-6 items-center justify-center rounded-md"
      :aria-label="`Actions for ${label}`"
      data-testid="row-actions"
      @click.stop
    >
      <Ellipsis class="size-4" aria-hidden="true" />
    </DropdownMenuTrigger>
    <DropdownMenuPortal>
      <DropdownMenuContent align="end" :side-offset="4" :class="contentClass">
        <template v-for="it in items" :key="it.id">
          <DropdownMenuSeparator v-if="it.separated" class="bg-border my-1 h-px" />
          <DropdownMenuItem
            :class="[itemClass, it.destructive ? 'text-destructive' : '']"
            :data-testid="`action-${it.id}`"
            @select="emit('select', it.id)"
          >
            <component
              :is="ICONS[it.icon as keyof typeof ICONS]"
              class="size-4"
              aria-hidden="true"
            />
            {{ it.label }}
          </DropdownMenuItem>
        </template>
      </DropdownMenuContent>
    </DropdownMenuPortal>
  </DropdownMenuRoot>

  <ContextMenuRoot v-else @update:open="(o: boolean) => emit('open', o)">
    <ContextMenuTrigger as-child><slot /></ContextMenuTrigger>
    <ContextMenuPortal>
      <ContextMenuContent :class="contentClass">
        <template v-for="it in items" :key="it.id">
          <ContextMenuSeparator v-if="it.separated" class="bg-border my-1 h-px" />
          <ContextMenuItem
            :class="[itemClass, it.destructive ? 'text-destructive' : '']"
            :data-testid="`context-${it.id}`"
            @select="emit('select', it.id)"
          >
            <component
              :is="ICONS[it.icon as keyof typeof ICONS]"
              class="size-4"
              aria-hidden="true"
            />
            {{ it.label }}
          </ContextMenuItem>
        </template>
      </ContextMenuContent>
    </ContextMenuPortal>
  </ContextMenuRoot>
</template>
