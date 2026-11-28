<script setup lang="ts">
import { Download, Upload } from '@lucide/vue'
import AppButton from '@/components/ui/AppButton.vue'
import { useDialogsStore } from '@/stores/dialogs'

const dialogs = useDialogsStore()
</script>

<template>
  <section class="flex flex-col gap-4">
    <p class="max-w-prose">
      The whole monitoring configuration can be written as files and read back. Keep the files in a
      Git repository to review changes as diffs and to rebuild or copy a site. Credential values are
      never in the files; they name the credentials they need.
    </p>
    <div class="flex flex-wrap gap-2">
      <AppButton
        data-testid="export-tree"
        @click="dialogs.open({ type: 'export', kind: 'tree', id: null, name: 'the whole tree' })"
      >
        <Download class="size-3.5" aria-hidden="true" />
        Export the whole tree
      </AppButton>
      <AppButton data-testid="import-tree" @click="dialogs.open({ type: 'import' })">
        <Upload class="size-3.5" aria-hidden="true" />
        Import files
      </AppButton>
    </div>
    <p class="text-muted-foreground max-w-prose">
      To export or import a single site, group or device, use its menu in the tree. The same can be
      done on the command line with <code>probeward admin export</code> and
      <code>probeward admin import</code>.
    </p>
  </section>
</template>
