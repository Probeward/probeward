<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api, ApiError } from '@/api/client'
import type { ApiToken } from '@/api/types'
import ApiTokensTable from '@/components/tokens/ApiTokensTable.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { useConfirmStore } from '@/stores/confirm'
import { useToastStore } from '@/stores/toast'

// For administrators: everyone's API tokens, with revoke. The secrets are not here and cannot
// be: only their hints are kept.
const toast = useToastStore()
const confirm = useConfirmStore()

const tokens = ref<ApiToken[]>([])
const loading = ref(true)
const error = ref('')
const busy = ref(false)

async function load() {
  try {
    tokens.value = await api.get('/api/v1/tokens', { query: { all: true } })
    error.value = ''
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : 'Could not load the tokens.'
  } finally {
    loading.value = false
  }
}
onMounted(load)

async function revoke(t: ApiToken) {
  const ok = await confirm.ask({
    title: `Revoke ${t.name}?`,
    message: `${t.owner ?? 'Its owner'}'s scripts that use it stop working at once.`,
    confirmLabel: 'Revoke token',
    destructive: true,
  })
  if (!ok) return
  busy.value = true
  try {
    await api.delete('/api/v1/tokens/{id}', { path: { id: t.id } })
    toast.success(`Revoked ${t.name}.`)
    await load()
  } catch (e) {
    toast.fail(e)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <section class="bg-card border-border mt-6 rounded-lg border p-4" data-testid="all-tokens">
    <h2 class="font-label mb-1.5">API tokens of all users</h2>
    <p class="text-muted-foreground mb-3 max-w-prose">
      Users create their own tokens under Account. You can see every token and revoke any of them; a
      revoked token stops working at once. Disabling a user also stops their tokens.
    </p>
    <StateBlock v-if="loading" state="loading" />
    <p v-else-if="error" class="text-destructive" role="alert">{{ error }}</p>
    <p v-else-if="tokens.length === 0" class="text-muted-foreground" data-testid="no-all-tokens">
      Nobody has created a token yet.
    </p>
    <ApiTokensTable v-else :tokens="tokens" show-owner :busy="busy" @revoke="revoke" />
  </section>
</template>
