<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Mail, Pencil, Plus, Send, Trash2 } from '@lucide/vue'
import { api, ApiError } from '@/api/client'
import type { Destination } from '@/api/types'
import DestinationDialog from '@/components/dialogs/DestinationDialog.vue'
import AppButton from '@/components/ui/AppButton.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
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
const dialog = ref<{ existing?: Destination } | null>(null)
const canEdit = computed(() => session.can('admin'))

// The real result of each test, kept next to the destination until the next one.
const testing = ref<string | null>(null)
const results = ref<Record<string, { ok: boolean; text: string }>>({})

async function load() {
  try {
    await catalog.fetchDestinations()
    error.value = null
  } catch (e) {
    error.value = e instanceof ApiError ? e : null
  } finally {
    loading.value = false
  }
}
onMounted(load)

function describe(d: Destination): string {
  const c = d.config as { to?: string[]; chat_id?: string }
  if (d.kind === 'email') return (c.to ?? []).join(', ')
  if (d.kind === 'telegram') return `chat ${c.chat_id ?? ''}`
  return d.credential_id ? 'URL stored in the vault' : 'no URL set'
}

async function sendTest(d: Destination) {
  testing.value = d.id
  try {
    await api.post('/api/v1/destinations/{id}/test', undefined, { path: { id: d.id } })
    results.value = {
      ...results.value,
      [d.id]: {
        ok: true,
        text: 'The test message was accepted by the channel. Check that it arrived.',
      },
    }
  } catch (e) {
    const text = e instanceof ApiError ? e.message : 'The test failed.'
    results.value = { ...results.value, [d.id]: { ok: false, text } }
  } finally {
    testing.value = null
  }
}

async function toggle(d: Destination, enabled: boolean) {
  try {
    await api.patch(
      '/api/v1/destinations/{id}',
      { version: d.version, enabled },
      { path: { id: d.id } },
    )
    await load()
  } catch (e) {
    toast.fail(e)
    await load()
  }
}

async function remove(d: Destination) {
  const ok = await confirm.ask({
    title: `Delete ${d.name}?`,
    message: 'Nodes that notify it will stop doing so. Past deliveries stay in the history.',
    confirmLabel: 'Delete',
    destructive: true,
  })
  if (!ok) return
  try {
    await api.delete('/api/v1/destinations/{id}', {
      path: { id: d.id },
      query: { version: d.version },
    })
    toast.success(`Deleted ${d.name}.`)
    await load()
  } catch (e) {
    if (e instanceof ApiError && e.detail?.usage?.length) {
      await confirm.ask({
        title: `${d.name} is still in use`,
        message: 'Remove it from these first:',
        details: e.detail.usage.map((u) => `${u.object_type} ${u.name}`),
        confirmLabel: 'Understood',
      })
    } else {
      toast.fail(e)
    }
  }
}
</script>

<template>
  <section class="flex flex-col gap-3">
    <div class="flex items-start justify-between gap-4">
      <p class="text-muted-foreground max-w-prose">
        Where Probeward tells you about an incident. Send a test to every new destination: it is the
        quickest way to know a real page will reach you.
      </p>
      <AppButton
        v-if="canEdit"
        variant="primary"
        data-testid="add-destination"
        @click="dialog = {}"
      >
        <Plus class="size-3.5" aria-hidden="true" /> Add destination
      </AppButton>
    </div>

    <StateBlock v-if="loading" state="loading" />
    <StateBlock v-else-if="error" state="error" :message="error.message" @retry="load" />
    <div
      v-else-if="catalog.destinations.length === 0"
      class="bg-card border-border flex flex-col items-center gap-2 rounded-lg border px-6 py-10 text-center"
      data-testid="destinations-empty"
    >
      <Mail class="text-muted-foreground size-6" aria-hidden="true" />
      <p class="font-medium">No notification destinations yet</p>
      <p class="text-muted-foreground max-w-prose">
        Add an email address, a webhook, a Discord channel, a Telegram chat, or a Slack or Teams
        channel, then
        use "Send test" to confirm it works. Without one, incidents open but nobody is told.
      </p>
    </div>
    <ul v-else class="flex flex-col gap-2">
      <li
        v-for="d in catalog.destinations"
        :key="d.id"
        class="bg-card border-border rounded-lg border p-3"
        data-testid="destination-row"
      >
        <div class="flex flex-wrap items-center gap-3">
          <div class="min-w-0 flex-1">
            <p class="font-medium">
              {{ d.name }}
              <span class="text-muted-foreground font-mono text-[0.8rem] uppercase">{{
                d.kind
              }}</span>
            </p>
            <p class="text-muted-foreground truncate font-mono text-[0.88rem]">{{ describe(d) }}</p>
          </div>
          <label v-if="canEdit" class="flex items-center gap-1.5">
            <input
              type="checkbox"
              class="accent-[var(--primary)]"
              :checked="d.enabled"
              @change="toggle(d, ($event.target as HTMLInputElement).checked)"
            />
            Enabled
          </label>
          <span v-else class="text-muted-foreground">{{ d.enabled ? 'Enabled' : 'Disabled' }}</span>
          <AppButton
            v-if="canEdit"
            size="sm"
            :loading="testing === d.id"
            data-testid="send-test"
            @click="sendTest(d)"
          >
            <Send class="size-3.5" aria-hidden="true" /> Send test
          </AppButton>
          <AppButton
            v-if="canEdit"
            size="sm"
            variant="ghost"
            :aria-label="`Edit ${d.name}`"
            @click="dialog = { existing: d }"
          >
            <Pencil class="size-3.5" aria-hidden="true" />
          </AppButton>
          <AppButton
            v-if="canEdit"
            size="sm"
            variant="ghost"
            :aria-label="`Delete ${d.name}`"
            @click="remove(d)"
          >
            <Trash2 class="size-3.5" aria-hidden="true" />
          </AppButton>
        </div>
        <p
          v-if="results[d.id]"
          class="mt-2 rounded-md border px-2.5 py-1.5"
          :class="
            results[d.id]?.ok
              ? 'border-success/40 bg-success/10'
              : 'border-destructive/40 bg-destructive/10'
          "
          :role="results[d.id]?.ok ? 'status' : 'alert'"
          data-testid="test-result"
        >
          <strong>{{ results[d.id]?.ok ? 'Sent.' : 'Failed.' }}</strong> {{ results[d.id]?.text }}
        </p>
      </li>
    </ul>
    <p v-if="!canEdit" class="text-muted-foreground">
      Only administrators can change notification destinations.
    </p>

    <DestinationDialog v-if="dialog" :existing="dialog.existing" @close="dialog = null" />
  </section>
</template>
