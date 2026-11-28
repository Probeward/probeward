<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { api } from '@/api/client'
import AppButton from '@/components/ui/AppButton.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { formatDateTime } from '@/lib/format'
import { usePaged } from '@/lib/usePaged'
import { useUsersStore } from '@/stores/users'

const usersStore = useUsersStore()
onMounted(() => void usersStore.ensure())

const objectType = ref('')
const actor = ref('')
const range = ref('all')
const open = ref<number | null>(null)

const OBJECT_TYPES = [
  'sensor',
  'device',
  'group',
  'probe',
  'user',
  'credential',
  'destination',
  'settings',
  'dependency',
  'discovery_job',
  'incident',
]

const paged = usePaged((cursor) =>
  api.get('/api/v1/audit', {
    query: {
      object_type: objectType.value || undefined,
      actor: actor.value || undefined,
      from:
        range.value === 'all'
          ? undefined
          : new Date(Date.now() - Number(range.value) * 3600_000).toISOString(),
      limit: 50,
      cursor,
    },
  }),
)
onMounted(paged.load)
watch([objectType, actor, range], paged.load)

const actorOptions = computed(() => [
  { value: '', label: 'Anyone' },
  ...usersStore.users.map((u) => ({ value: u.id, label: u.username })),
])
</script>

<template>
  <section class="flex flex-col gap-3">
    <p class="text-muted-foreground max-w-prose">
      Every configuration change and control action, with who did it. Secrets are redacted.
    </p>
    <div class="flex flex-wrap items-end gap-3">
      <label class="flex flex-col gap-1">
        <span class="font-label">Object</span>
        <AppSelect
          v-model="objectType"
          :options="[
            { value: '', label: 'Any object' },
            ...OBJECT_TYPES.map((o) => ({ value: o, label: o })),
          ]"
          class="w-44"
        />
      </label>
      <label class="flex flex-col gap-1">
        <span class="font-label">Who</span>
        <AppSelect v-model="actor" :options="actorOptions" class="w-44" />
      </label>
      <label class="flex flex-col gap-1">
        <span class="font-label">When</span>
        <AppSelect
          v-model="range"
          :options="[
            { value: '1', label: 'Last hour' },
            { value: '24', label: 'Last 24 hours' },
            { value: '168', label: 'Last 7 days' },
            { value: 'all', label: 'All time' },
          ]"
          class="w-40"
        />
      </label>
    </div>

    <StateBlock v-if="paged.loading.value" state="loading" />
    <StateBlock
      v-else-if="paged.error.value && !paged.items.value.length"
      state="error"
      :message="paged.error.value.message"
      @retry="paged.load"
    />
    <p v-else-if="paged.items.value.length === 0" class="text-muted-foreground py-8 text-center">
      No audit entries match.
    </p>
    <div v-else class="bg-card border-border overflow-x-auto rounded-lg border">
      <table class="w-full min-w-[44rem] text-left" data-testid="audit-table">
        <thead>
          <tr class="text-muted-foreground border-border border-b">
            <th class="font-label px-4 py-2 font-normal">When</th>
            <th class="font-label px-2 py-2 font-normal">Who</th>
            <th class="font-label px-2 py-2 font-normal">Action</th>
            <th class="font-label px-2 py-2 font-normal">Object</th>
            <th class="px-2 py-2" />
          </tr>
        </thead>
        <tbody class="divide-border divide-y">
          <template v-for="e in paged.items.value" :key="e.id">
            <tr data-testid="audit-row">
              <td class="px-4 py-1.5 font-mono text-[0.85rem]">{{ formatDateTime(e.at) }}</td>
              <td class="px-2 py-1.5">
                {{ e.actor.name ?? e.actor.kind
                }}<span
                  v-if="e.source_ip"
                  class="text-muted-foreground block font-mono text-[0.78rem]"
                  >{{ e.source_ip }}</span
                >
              </td>
              <td class="px-2 py-1.5 font-mono text-[0.88rem]">{{ e.action }}</td>
              <td class="px-2 py-1.5">
                {{ e.object_type
                }}<span
                  v-if="e.object_id"
                  class="text-muted-foreground block font-mono text-[0.78rem]"
                  >{{ e.object_id.slice(0, 13) }}</span
                >
              </td>
              <td class="px-2 py-1.5 text-right">
                <AppButton
                  v-if="e.before || e.after"
                  size="sm"
                  variant="ghost"
                  :aria-expanded="open === e.id"
                  @click="open = open === e.id ? null : e.id"
                >
                  {{ open === e.id ? 'Hide' : 'Details' }}
                </AppButton>
              </td>
            </tr>
            <tr v-if="open === e.id">
              <td colspan="5" class="bg-muted/40 grid gap-3 px-4 py-2 md:grid-cols-2">
                <div v-if="e.before">
                  <p class="font-label mb-1">Before</p>
                  <pre class="overflow-x-auto font-mono text-[0.8rem]">{{
                    JSON.stringify(e.before, null, 2)
                  }}</pre>
                </div>
                <div v-if="e.after">
                  <p class="font-label mb-1">After</p>
                  <pre class="overflow-x-auto font-mono text-[0.8rem]">{{
                    JSON.stringify(e.after, null, 2)
                  }}</pre>
                </div>
              </td>
            </tr>
          </template>
        </tbody>
      </table>
      <div v-if="paged.cursor.value" class="border-border border-t p-2 text-center">
        <AppButton size="sm" variant="ghost" :loading="paged.loadingMore.value" @click="paged.more"
          >Load older</AppButton
        >
      </div>
    </div>
  </section>
</template>
