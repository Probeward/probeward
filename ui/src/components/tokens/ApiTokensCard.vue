<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Check, Copy } from '@lucide/vue'
import { api, ApiError } from '@/api/client'
import type { Action, ApiToken, CreatedToken, Role } from '@/api/types'
import ApiTokensTable from '@/components/tokens/ApiTokensTable.vue'
import AppButton from '@/components/ui/AppButton.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { ACTION_LABELS, ROLE_ACTIONS } from '@/lib/access'
import { copyText } from '@/lib/clipboard'
import { tokenExample } from '@/lib/pushExamples'
import { useSubmit } from '@/lib/useSubmit'
import { useConfirmStore } from '@/stores/confirm'
import { useSessionStore } from '@/stores/session'
import { useToastStore } from '@/stores/toast'
import { useTreeStore } from '@/stores/tree'

// Personal API tokens for scripts: created here for yourself, shown once, revoked here.
const session = useSessionStore()
const toast = useToastStore()
const confirm = useConfirmStore()
const tree = useTreeStore()

const tokens = ref<ApiToken[]>([])
const loading = ref(true)
const loadError = ref('')
const busy = ref(false)

async function load() {
  try {
    tokens.value = await api.get('/api/v1/tokens')
    loadError.value = ''
  } catch (e) {
    loadError.value = e instanceof ApiError ? e.message : 'Could not load your tokens.'
  } finally {
    loading.value = false
  }
}
onMounted(() => {
  void load()
  if (!tree.built) void tree.fetch()
})

const ALL_ROLES: { value: Role; label: string }[] = [
  { value: 'viewer', label: 'Viewer: read only' },
  { value: 'operator', label: 'Operator: configure and control' },
  { value: 'admin', label: 'Administrator: everything' },
]
const RANK: Record<Role, number> = { viewer: 1, operator: 2, admin: 3 }
// A token can be at most as powerful as the person who makes it. Someone with grants only on
// parts of the tree has no global role; the server checks those against the grants.
const roles = computed(() =>
  ALL_ROLES.filter((r) => !session.role || RANK[r.value] <= RANK[session.role]),
)

/** `all`, or `kind:id` of a probe, group or device the token is limited to. */
const scope = ref('all')
const scopes = computed(() => {
  const out = [{ value: 'all', label: 'Everything you can reach' }]
  const walk = (
    nodes: readonly {
      kind: string
      id: string
      name: string
      depth: number
      children: readonly unknown[]
    }[],
  ) => {
    for (const n of nodes) {
      if (n.kind === 'sensor') continue
      out.push({
        value: `${n.kind}:${n.id}`,
        label: `${'\u00a0\u00a0'.repeat(n.depth)}${n.name} (${n.kind})`,
      })
      walk(n.children as typeof nodes)
    }
  }
  walk(tree.roots)
  return out
})
/** Actions to narrow the token to; none ticked means every action of the role. */
const limit = ref<Action[]>([])
const offered = computed((): Action[] => [
  ...ROLE_ACTIONS[role.value],
  ...(role.value === 'admin' && scope.value === 'all' ? (['administer'] as const) : []),
])
function toggleAction(a: Action, on: boolean) {
  limit.value = on ? [...limit.value, a] : limit.value.filter((x) => x !== a)
}

const form = useSubmit()
const name = ref('')
const role = ref<Role>('viewer')
const expires = ref('')
const created = ref<CreatedToken | null>(null)
const copied = ref(false)
const origin = typeof window === 'undefined' ? '' : window.location.origin

async function create() {
  const r = await form.run(() =>
    api.post('/api/v1/tokens', {
      name: name.value.trim(),
      role: role.value,
      scope:
        scope.value === 'all'
          ? { kind: 'all' }
          : { kind: scope.value.split(':')[0] ?? '', id: scope.value.split(':')[1] ?? null },
      actions: limit.value.length ? offered.value.filter((a) => limit.value.includes(a)) : null,
      // The end of the chosen day, in the browser's time zone.
      expires_at: expires.value ? new Date(`${expires.value}T23:59:59`).toISOString() : null,
    }),
  )
  if (r) {
    created.value = r
    name.value = ''
    expires.value = ''
    limit.value = []
    await load()
  }
}

async function copy() {
  copied.value = created.value ? await copyText(created.value.secret) : false
}

async function revoke(t: ApiToken) {
  const ok = await confirm.ask({
    title: `Revoke ${t.name}?`,
    message: 'Scripts that use it stop working at once. This cannot be undone.',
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
  <section id="api-tokens" class="bg-card border-border rounded-lg border p-4" data-testid="tokens">
    <h2 class="font-label mb-1.5">API tokens</h2>
    <p class="text-muted-foreground mb-3 max-w-prose">
      A token lets a script call the API as you, without a login or a CSRF header, with a role of
      its own that is at most yours, over everything you can reach or one part of the tree. Send it
      as
      <span class="font-mono">Authorization: Bearer</span>. It cannot create tokens or change
      passwords.
    </p>

    <div
      v-if="created"
      class="border-border bg-muted mb-4 flex flex-col gap-2 rounded-md border p-3"
      data-testid="token-created"
    >
      <p class="font-medium">Token “{{ created.name }}” created. Copy it now.</p>
      <p class="text-muted-foreground">
        It is shown only this time. Probeward keeps no copy that could show it again.
      </p>
      <div class="flex gap-2">
        <input
          :value="created.secret"
          readonly
          class="border-input bg-background h-7.5 min-w-0 flex-1 rounded-md border px-2 font-mono text-[0.85rem]"
          aria-label="The new token"
          data-testid="token-secret"
          @focus="($event.target as HTMLInputElement).select()"
        />
        <AppButton data-testid="token-copy" @click="copy">
          <component :is="copied ? Check : Copy" class="size-3.5" aria-hidden="true" />
          {{ copied ? 'Copied' : 'Copy' }}
        </AppButton>
      </div>
      <pre class="bg-background overflow-x-auto rounded-md p-2.5 font-mono text-[0.8rem]">{{
        tokenExample(origin, created.secret)
      }}</pre>
      <div>
        <AppButton data-testid="token-saved" @click="created = null">I have saved it</AppButton>
      </div>
    </div>

    <form class="mb-4 grid max-w-2xl gap-3 sm:grid-cols-3" @submit.prevent="create">
      <div class="sm:col-span-3"><FormError :message="form.summary.value" /></div>
      <FormField v-slot="{ id, invalid }" label="Name" :error="form.field('name')" required>
        <AppInput
          :id="id"
          v-model="name"
          placeholder="nightly backup check"
          :invalid="invalid"
          data-testid="token-name"
        />
      </FormField>
      <FormField v-slot="{ id, invalid }" label="Role" :error="form.field('role')">
        <AppSelect :id="id" v-model="role" :options="roles" :invalid="invalid" />
      </FormField>
      <FormField
        v-slot="{ id, invalid }"
        label="Expires on"
        :error="form.field('expires_at')"
        hint="Leave empty for no expiry."
      >
        <AppInput :id="id" v-model="expires" type="date" :invalid="invalid" />
      </FormField>
      <FormField
        v-slot="{ id, invalid }"
        label="Works on"
        :error="form.field('scope')"
        class="sm:col-span-2"
      >
        <AppSelect
          :id="id"
          v-model="scope"
          :options="scopes"
          :invalid="invalid"
          data-testid="token-scope"
        />
      </FormField>
      <fieldset class="flex flex-col gap-1">
        <legend class="font-label mb-1">Only these actions</legend>
        <label v-for="a in offered" :key="a" class="flex items-center gap-2">
          <input
            type="checkbox"
            :checked="limit.includes(a)"
            :data-testid="`token-action-${a}`"
            @change="toggleAction(a, ($event.target as HTMLInputElement).checked)"
          />
          {{ ACTION_LABELS[a] }}
        </label>
        <FormError :message="form.field('actions') ?? null" />
      </fieldset>
      <div class="sm:col-span-3">
        <AppButton
          type="submit"
          variant="primary"
          :loading="form.busy.value"
          data-testid="token-create"
          >Create token</AppButton
        >
      </div>
    </form>

    <StateBlock v-if="loading" state="loading" />
    <p v-else-if="loadError" class="text-destructive" role="alert">{{ loadError }}</p>
    <p v-else-if="tokens.length === 0" class="text-muted-foreground" data-testid="no-tokens">
      You have no tokens yet.
    </p>
    <ApiTokensTable v-else :tokens="tokens" :busy="busy" @revoke="revoke" />
  </section>
</template>
