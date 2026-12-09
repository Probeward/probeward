<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { KeyRound, Pencil, Plus, Trash2 } from '@lucide/vue'
import { api, ApiError } from '@/api/client'
import type { Credential } from '@/api/types'
import CredentialDialog from '@/components/dialogs/CredentialDialog.vue'
import AppButton from '@/components/ui/AppButton.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { formatDateTime } from '@/lib/format'
import { useCatalogStore } from '@/stores/catalog'
import { useConfirmStore } from '@/stores/confirm'
import { useSessionStore } from '@/stores/session'
import { useToastStore } from '@/stores/toast'

const catalog = useCatalogStore()
const session = useSessionStore()
const confirm = useConfirmStore()
const toast = useToastStore()

const loading = ref(true)
const error = ref<ApiError | null>(null)
const dialog = ref<{ existing?: Credential } | null>(null)
const canEdit = computed(() => session.can('admin'))

async function load() {
  try {
    await catalog.fetchCredentials()
    error.value = null
  } catch (e) {
    error.value = e instanceof ApiError ? e : null
  } finally {
    loading.value = false
  }
}
onMounted(load)

const KIND_LABEL: Record<string, string> = {
  snmp_v2c: 'SNMP v1/v2c',
  snmp_v3: 'SNMP v3',
  ssh_password: 'SSH password',
  ssh_key: 'SSH key',
  smtp: 'SMTP login',
  login: 'Login (mail, FTP or MQTT)',
  secret: 'Secret URL or token',
  windows: 'Windows (WinRM)',
  radius: 'RADIUS login',
  vsphere: 'VMware vSphere',
  tls_client: 'TLS client certificate',
  aws: 'AWS access key',
  kubernetes: 'Kubernetes service account',
}

async function remove(c: Credential) {
  let usage: { name: string; object_type: string; field: string }[]
  try {
    usage = (await api.get('/api/v1/credentials/{id}/usage', { path: { id: c.id } })).usage
  } catch (e) {
    toast.fail(e)
    return
  }
  if (usage.length > 0) {
    await confirm.ask({
      title: `${c.name} is still in use`,
      message: 'Change these first, then delete the credential:',
      details: usage.map((u) => `${u.object_type} ${u.name} (${u.field})`),
      confirmLabel: 'Understood',
    })
    return
  }
  const ok = await confirm.ask({
    title: `Delete ${c.name}?`,
    message:
      c.source === 'openbao'
        ? 'Only the reference is removed. The secret stays in OpenBao.'
        : 'The stored value is destroyed and cannot be recovered.',
    confirmLabel: 'Delete',
    destructive: true,
  })
  if (!ok) return
  try {
    await api.delete('/api/v1/credentials/{id}', { path: { id: c.id } })
    toast.success(`Deleted ${c.name}.`)
    await load()
  } catch (e) {
    toast.fail(e)
  }
}
</script>

<template>
  <section class="flex flex-col gap-3">
    <div class="flex items-start justify-between gap-4">
      <p class="text-muted-foreground max-w-prose">
        Credentials are what Probeward uses to read your devices and to send notifications. Their
        values are write-only: once saved they are never shown again. A value can also stay in
        OpenBao, and then Probeward keeps only where to read it from.
      </p>
      <AppButton v-if="canEdit" variant="primary" data-testid="add-credential" @click="dialog = {}">
        <Plus class="size-3.5" aria-hidden="true" /> Add credential
      </AppButton>
    </div>

    <StateBlock v-if="loading" state="loading" />
    <StateBlock v-else-if="error" state="error" :message="error.message" @retry="load" />
    <div
      v-else-if="catalog.credentials.length === 0"
      class="bg-card border-border flex flex-col items-center gap-2 rounded-lg border px-6 py-10 text-center"
      data-testid="credentials-empty"
    >
      <KeyRound class="text-muted-foreground size-6" aria-hidden="true" />
      <p class="font-medium">No credentials yet</p>
      <p class="text-muted-foreground max-w-prose">
        Discovery needs a read-only SNMP community or user, an SSH login, a Windows or vSphere
        account to look inside devices. Add one here, or create it from the discovery wizard.
      </p>
    </div>
    <div v-else class="bg-card border-border overflow-x-auto rounded-lg border">
      <table class="w-full min-w-[36rem] text-left" data-testid="credentials-table">
        <thead>
          <tr class="text-muted-foreground border-border border-b">
            <th class="font-label px-4 py-2 font-normal">Name</th>
            <th class="font-label px-2 py-2 font-normal">Kind</th>
            <th class="font-label px-2 py-2 font-normal">Used by</th>
            <th class="font-label px-2 py-2 font-normal">Updated</th>
            <th class="px-2 py-2" />
          </tr>
        </thead>
        <tbody class="divide-border divide-y">
          <tr v-for="c in catalog.credentials" :key="c.id" data-testid="credential-row">
            <td class="px-4 py-2 font-medium">{{ c.name }}</td>
            <td class="px-2 py-2">
              {{ KIND_LABEL[c.kind] ?? c.kind }}
              <span
                v-if="c.warden_release"
                class="text-muted-foreground block text-[0.82rem]"
                data-testid="warden-release-note"
                >May be released to a Warden</span
              >
              <span
                v-if="c.source === 'openbao' && c.reference"
                class="text-muted-foreground block text-[0.82rem]"
                data-testid="credential-reference"
              >
                OpenBao:
                <span class="font-mono">{{ c.reference.mount }}/{{ c.reference.path }}</span
                >,
                {{
                  c.resolved_at
                    ? `read ${formatDateTime(c.resolved_at)}`
                    : 'not read by the core yet'
                }}
              </span>
            </td>
            <td class="px-2 py-2 font-mono text-[0.9rem]">{{ c.in_use }}</td>
            <td class="text-muted-foreground px-2 py-2 font-mono text-[0.85rem]">
              {{ formatDateTime(c.updated_at) }}
            </td>
            <td class="px-2 py-2 text-right whitespace-nowrap">
              <template v-if="canEdit">
                <AppButton
                  size="sm"
                  variant="ghost"
                  :aria-label="`Replace ${c.name}`"
                  @click="dialog = { existing: c }"
                >
                  <Pencil class="size-3.5" aria-hidden="true" /> Replace
                </AppButton>
                <AppButton
                  size="sm"
                  variant="ghost"
                  :aria-label="`Delete ${c.name}`"
                  @click="remove(c)"
                >
                  <Trash2 class="size-3.5" aria-hidden="true" />
                </AppButton>
              </template>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-if="!canEdit" class="text-muted-foreground">
      Only administrators can add, replace or delete credentials.
    </p>

    <CredentialDialog v-if="dialog" :existing="dialog.existing" @close="dialog = null" />
  </section>
</template>
