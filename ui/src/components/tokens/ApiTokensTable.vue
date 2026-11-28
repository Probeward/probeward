<script setup lang="ts">
import type { ApiToken } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import LevelBadge from '@/components/status/LevelBadge.vue'
import { formatDateTime } from '@/lib/format'
import { tokenReach } from '@/lib/grants'
import { useTreeStore } from '@/stores/tree'

// A list of API tokens. It never has a secret to show: only a hint, the role, and when the
// token was last used.
defineProps<{ tokens: ApiToken[]; showOwner?: boolean; busy?: boolean }>()
const emit = defineEmits<{ revoke: [token: ApiToken] }>()
const tree = useTreeStore()
const nameOf = (kind: string, id: string) => tree.node(`${kind}:${id}`)?.name ?? null
</script>

<template>
  <div class="overflow-x-auto">
    <table class="w-full min-w-[40rem] text-left" data-testid="token-table">
      <thead>
        <tr class="text-muted-foreground border-border border-b">
          <th class="font-label px-2 py-2 font-normal">Name</th>
          <th v-if="showOwner" class="font-label px-2 py-2 font-normal">Owner</th>
          <th class="font-label px-2 py-2 font-normal">Role</th>
          <th class="font-label px-2 py-2 font-normal">Works on</th>
          <th class="font-label px-2 py-2 font-normal">Token</th>
          <th class="font-label px-2 py-2 font-normal">Expires</th>
          <th class="font-label px-2 py-2 font-normal">Last used</th>
          <th class="font-label px-2 py-2 font-normal">Status</th>
          <th class="px-2 py-2"><span class="sr-only">Actions</span></th>
        </tr>
      </thead>
      <tbody class="divide-border divide-y">
        <tr v-for="t in tokens" :key="t.id" data-testid="token-row" :data-status="t.status">
          <td class="px-2 py-1.5 font-medium">{{ t.name }}</td>
          <td v-if="showOwner" class="px-2 py-1.5">{{ t.owner ?? 'unknown' }}</td>
          <td class="px-2 py-1.5">{{ t.role }}</td>
          <td class="px-2 py-1.5 text-[0.9rem]" data-testid="token-reach">
            {{ tokenReach(t, nameOf) }}
          </td>
          <td class="px-2 py-1.5 font-mono text-[0.85rem]">{{ t.hint }}</td>
          <td class="px-2 py-1.5 text-[0.9rem]">
            {{ t.expires_at ? formatDateTime(t.expires_at) : 'never' }}
          </td>
          <td class="px-2 py-1.5 text-[0.9rem]">
            <template v-if="t.last_used_at"
              >{{ formatDateTime(t.last_used_at)
              }}<template v-if="t.last_used_ip">
                from <span class="font-mono">{{ t.last_used_ip }}</span></template
              ></template
            ><template v-else>never</template>
          </td>
          <td class="px-2 py-1.5">
            <LevelBadge
              :level="t.status === 'active' ? 'up' : t.status === 'expired' ? 'unknown' : 'down'"
              :label="
                t.status === 'active' ? 'Active' : t.status === 'expired' ? 'Expired' : 'Revoked'
              "
            />
          </td>
          <td class="px-2 py-1.5 text-right">
            <AppButton
              v-if="t.status === 'active'"
              size="sm"
              variant="destructive"
              :disabled="busy"
              :aria-label="`Revoke ${t.name}`"
              data-testid="token-revoke"
              @click="emit('revoke', t)"
              >Revoke</AppButton
            >
          </td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
