<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import { Plus, Trash2 } from '@lucide/vue'
import { api, ApiError } from '@/api/client'
import type { AccessVia, DirectoryUser, NodeAccess, Role } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { ACTION_LABELS, ROLE_LABELS, ROLE_MEANING } from '@/lib/access'
import { grantSourceText, grantTarget, viaText } from '@/lib/grants'
import { useSubmit } from '@/lib/useSubmit'
import { useConfirmStore } from '@/stores/confirm'
import { useToastStore } from '@/stores/toast'

// Who can see and do what on a node, and why: every grant that reaches it, from this node or
// from above. Shown to those who manage the node; a sensor's access is its device's.
const props = defineProps<{ kind: 'probe' | 'group' | 'device'; id: string; name: string }>()

const toast = useToastStore()
const confirm = useConfirmStore()
const data = ref<NodeAccess | null>(null)
const loading = ref(false)
const error = ref<ApiError | null>(null)
const explained = ref<string | null>(null)

async function load() {
  loading.value = true
  try {
    data.value = await api.get('/api/v1/nodes/{kind}/{id}/access', {
      path: { kind: props.kind, id: props.id },
    })
    error.value = null
  } catch (e) {
    error.value = e instanceof ApiError ? e : new ApiError(0, null)
  } finally {
    loading.value = false
  }
}
watch(() => [props.kind, props.id], load, { immediate: true })

// Adding --------------------------------------------------------------------------------------
const adding = ref(false)
const directory = ref<DirectoryUser[]>([])
const userId = ref('')
const role = ref<Role>('viewer')
const add = useSubmit()

async function startAdd() {
  adding.value = true
  add.reset()
  try {
    directory.value = await api.get('/api/v1/access/users')
  } catch (e) {
    toast.fail(e)
  }
}

const userOptions = computed(() =>
  directory.value.map((u) => ({
    value: u.id,
    label: u.display_name ? `${u.display_name} (${u.username})` : u.username,
  })),
)
const roleOptions = computed(() =>
  (data.value?.grantable_roles ?? []).map((r) => ({
    value: r,
    label: `${ROLE_LABELS[r]}: ${ROLE_MEANING[r]}`,
  })),
)

async function submitAdd() {
  const r = await add.run(() =>
    api.post('/api/v1/grants', {
      user_id: userId.value,
      node_kind: props.kind,
      node_id: props.id,
      role: role.value,
    }),
  )
  if (r) {
    toast.success(`Gave ${ROLE_LABELS[r.role].toLowerCase()} on ${props.name}.`)
    adding.value = false
    userId.value = ''
    await load()
  }
}

async function remove(username: string, v: AccessVia) {
  if (!v.grant.id) return
  const ok = await confirm.ask({
    title: `Remove ${username}'s ${ROLE_LABELS[v.grant.role].toLowerCase()} grant on ${v.grant.node_name}?`,
    message: 'It stops at once, on that node and everything below it.',
    confirmLabel: 'Remove',
    destructive: true,
  })
  if (!ok) return
  try {
    await api.delete('/api/v1/grants/{id}', { path: { id: v.grant.id } })
    toast.success(`Removed the grant.`)
    await load()
  } catch (e) {
    toast.fail(e)
  }
}
</script>

<template>
  <section class="bg-card border-border rounded-lg border" data-testid="access-panel">
    <header class="border-border flex items-center justify-between gap-3 border-b px-4 py-2.5">
      <div>
        <h2 class="font-label">Access</h2>
        <p class="text-muted-foreground text-[0.88rem]">
          Who can see and change {{ name }}. A role reaches everything below the node it is given
          on; the highest one counts.
        </p>
      </div>
      <AppButton
        v-if="data?.grantable_roles.length && !adding"
        size="sm"
        data-testid="add-grant"
        @click="startAdd"
        ><Plus class="size-3.5" aria-hidden="true" /> Give access</AppButton
      >
    </header>

    <form
      v-if="adding"
      class="border-border grid gap-3 border-b px-4 py-3 sm:grid-cols-2"
      data-testid="grant-form"
      @submit.prevent="submitAdd"
    >
      <div class="sm:col-span-2"><FormError :message="add.summary.value" /></div>
      <FormField
        v-slot="{ id: fieldId, invalid }"
        label="User"
        :error="add.field('user_id')"
        required
      >
        <AppSelect
          :id="fieldId"
          v-model="userId"
          :options="userOptions"
          :invalid="invalid"
          placeholder="Choose a user"
          data-testid="grant-user"
        />
      </FormField>
      <FormField
        v-slot="{ id: fieldId, invalid }"
        label="Role here"
        :error="add.field('role')"
        required
      >
        <AppSelect
          :id="fieldId"
          v-model="role"
          :options="roleOptions"
          :invalid="invalid"
          data-testid="grant-role"
        />
      </FormField>
      <div class="flex gap-2 sm:col-span-2">
        <AppButton type="submit" variant="primary" :loading="add.busy.value" :disabled="!userId"
          >Give access</AppButton
        >
        <AppButton variant="ghost" @click="adding = false">Cancel</AppButton>
      </div>
    </form>

    <StateBlock v-if="loading && !data" state="loading" />
    <StateBlock v-else-if="error" state="error" :message="error.message" @retry="load" />
    <ul v-else-if="data" class="divide-border divide-y">
      <li
        v-for="e in data.entries"
        :key="e.user_id"
        class="px-4 py-2.5"
        :data-testid="`access-${e.username}`"
      >
        <div class="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span class="font-medium">{{ e.display_name ?? e.username }}</span>
          <span v-if="e.display_name" class="text-muted-foreground">{{ e.username }}</span>
          <span
            class="border-border rounded border px-1.5 text-[0.82rem]"
            data-testid="access-role"
            >{{ ROLE_LABELS[e.role] }}</span
          >
          <span class="text-muted-foreground flex-1 text-[0.88rem]">{{
            e.via.map(viaText).join('; ')
          }}</span>
          <AppButton
            size="sm"
            variant="ghost"
            :aria-expanded="explained === e.user_id"
            data-testid="explain-access"
            @click="explained = explained === e.user_id ? null : e.user_id"
            >Why?</AppButton
          >
        </div>
        <div
          v-if="explained === e.user_id"
          class="bg-muted/40 mt-2 flex flex-col gap-2 rounded-md p-3"
          data-testid="access-explanation"
        >
          <p>
            {{ e.username }} {{ ROLE_MEANING[e.role] }}. Here that means:
            {{ e.actions.map((a) => ACTION_LABELS[a].toLowerCase()).join(', ') }}.
          </p>
          <ul class="flex flex-col gap-1.5">
            <li
              v-for="v in e.via"
              :key="v.grant.id ?? `${v.grant.source}-${v.grant.role}`"
              class="flex items-start gap-2"
            >
              <p class="flex-1">
                <span class="font-medium">{{ ROLE_LABELS[v.grant.role] }}</span>
                on
                <RouterLink
                  v-if="grantTarget(v.grant) && v.inherited"
                  :to="grantTarget(v.grant)!"
                  class="font-medium underline"
                  >{{ v.grant.node_name }}</RouterLink
                >
                <span v-else class="font-medium">{{ v.grant.node_name }}</span>
                <span class="text-muted-foreground">
                  ({{ v.inherited ? 'inherited by this node' : 'given here' }}).
                  {{ grantSourceText(v.grant) }}</span
                >
              </p>
              <AppButton
                v-if="v.removable && v.grant.id"
                size="sm"
                variant="ghost"
                :aria-label="`Remove ${e.username}'s grant on ${v.grant.node_name}`"
                @click="remove(e.username, v)"
              >
                <Trash2 class="size-3.5" aria-hidden="true" />
              </AppButton>
            </li>
          </ul>
        </div>
      </li>
      <li v-if="!data.entries.length" class="text-muted-foreground px-4 py-2.5">
        Nobody has access here.
      </li>
    </ul>
  </section>
</template>
