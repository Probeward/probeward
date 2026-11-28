<script setup lang="ts">
import { ref, watch } from 'vue'
import { Download } from '@lucide/vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import { exportQuery } from '@/lib/configFiles'
import type { NodeType } from '@/lib/treeModel'

// The browser downloads the export straight from the API: the file is built by the server, so
// the page holds nothing and the session cookie is enough.
const props = defineProps<{ kind: NodeType | 'tree'; id: string | null; name: string }>()
const emit = defineEmits<{ close: [] }>()

const open = ref(true)
watch(open, (v) => !v && emit('close'))

const layout = ref<'directory' | 'single'>('directory')
const href = () => exportQuery(props.kind, props.id, layout.value)
const title = () => (props.kind === 'tree' ? 'Export the whole tree' : `Export ${props.name}`)
</script>

<template>
  <AppDialog
    v-model:open="open"
    :title="title()"
    description="Writes the monitoring configuration as files, to keep in Git. Credential values are never included."
  >
    <fieldset class="flex flex-col gap-2">
      <legend class="mb-1 font-medium">Layout</legend>
      <label class="flex items-start gap-2">
        <input
          v-model="layout"
          type="radio"
          value="directory"
          class="mt-1"
          data-testid="layout-directory"
        />
        <span>
          <span class="font-medium">A directory of files</span>
          <span class="text-muted-foreground block">
            One file per site, group and device, in a .tar archive. Diffs and merges well.
          </span>
        </span>
      </label>
      <label class="flex items-start gap-2">
        <input
          v-model="layout"
          type="radio"
          value="single"
          class="mt-1"
          data-testid="layout-single"
        />
        <span>
          <span class="font-medium">One file</span>
          <span class="text-muted-foreground block">
            Everything in one YAML file. Easy to pass around.
          </span>
        </span>
      </label>
    </fieldset>
    <template #footer>
      <button
        type="button"
        class="border-input bg-secondary text-secondary-foreground hover:bg-accent inline-flex h-7.5 items-center rounded-md border px-3 font-medium"
        @click="open = false"
      >
        Cancel
      </button>
      <a
        :href="href()"
        download
        data-testid="export-download"
        class="bg-primary text-primary-foreground hover:bg-primary/90 inline-flex h-7.5 items-center gap-1.5 rounded-md px-3 font-medium"
        @click="open = false"
      >
        <Download class="size-3.5" aria-hidden="true" />
        Download
      </a>
    </template>
  </AppDialog>
</template>
