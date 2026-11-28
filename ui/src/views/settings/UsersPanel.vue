<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { Plus } from '@lucide/vue'
import { api, ApiError } from '@/api/client'
import type { Role, User } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import AllTokensPanel from '@/components/tokens/AllTokensPanel.vue'
import UserAccessDialog from '@/components/access/UserAccessDialog.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { useSubmit } from '@/lib/useSubmit'
import { useConfirmStore } from '@/stores/confirm'
import { useSessionStore } from '@/stores/session'
import { useToastStore } from '@/stores/toast'
import { useUsersStore } from '@/stores/users'

const session = useSessionStore()
const toast = useToastStore()
const confirm = useConfirmStore()
const usersStore = useUsersStore()

const users = ref<User[]>([])
const loading = ref(true)
const error = ref<ApiError | null>(null)

async function load() {
  try {
    users.value = await api.get('/api/v1/users')
    usersStore.users = users.value
    // The open access dialog must save against the new version.
    const open = accessFor.value
    if (open) accessFor.value = users.value.find((u) => u.id === open.id) ?? null
    error.value = null
  } catch (e) {
    error.value = e instanceof ApiError ? e : null
  } finally {
    loading.value = false
  }
}
const ssoConfigured = ref(false)
onMounted(async () => {
  await load()
  try {
    const c = await api.get('/api/v1/settings/oidc')
    ssoConfigured.value = Boolean(c.issuer)
  } catch {
    // Without the settings the subject field is not offered; nothing else depends on it.
  }
})

/** A global role is a grant on the whole tree; `none` leaves only grants on parts of it. */
type RoleChoice = Role | 'none'
const ROLES: { value: RoleChoice; label: string }[] = [
  { value: 'none', label: 'No global role: only what grants give' },
  { value: 'viewer', label: 'Viewer: sees everything' },
  { value: 'operator', label: 'Operator: configures and controls everything' },
  { value: 'admin', label: 'Administrator: everything' },
]
const roleOf = (c: RoleChoice): Role | null => (c === 'none' ? null : c)
const roleText = (c: RoleChoice) => (c === 'none' ? 'without a global role' : `now ${c}`)

function signIn(u: User): string {
  const ways = [u.has_password ? 'Password' : null, u.sso_subject ? 'Single sign-on' : null]
  const s = ways.filter(Boolean).join(', ') || 'Single sign-on'
  return u.break_glass ? `${s}, break-glass` : s
}

const accessFor = ref<User | null>(null)
const accessOpen = ref(false)
function openAccess(u: User) {
  accessFor.value = u
  accessOpen.value = true
}

// Create ---------------------------------------------------------------------------------------
const creating = ref(false)
const create = useSubmit()
const nu = ref({ username: '', display_name: '', password: '', role: 'operator' as RoleChoice })

async function submitCreate() {
  const r = await create.run(() =>
    api.post('/api/v1/users', {
      username: nu.value.username.trim(),
      display_name: nu.value.display_name.trim() || null,
      password: nu.value.password,
      role: roleOf(nu.value.role),
    }),
  )
  if (r) {
    toast.success(`Created user ${r.username}.`)
    nu.value = { username: '', display_name: '', password: '', role: 'operator' }
    creating.value = false
    await load()
  }
}

// Row actions ----------------------------------------------------------------------------------
async function update(u: User, body: { role?: Role | null; disabled?: boolean }, done: string) {
  try {
    await api.patch('/api/v1/users/{id}', { ...body, version: u.version }, { path: { id: u.id } })
    toast.success(done)
  } catch (e) {
    toast.fail(e)
  }
  await load()
}

async function toggleDisabled(u: User) {
  if (!u.disabled) {
    const ok = await confirm.ask({
      title: `Disable ${u.username}?`,
      message: 'They are logged out at once and cannot log in until re-enabled.',
      confirmLabel: 'Disable',
      destructive: true,
    })
    if (!ok) return
  }
  await update(
    u,
    { disabled: !u.disabled },
    u.disabled ? `Enabled ${u.username}.` : `Disabled ${u.username}.`,
  )
}

async function resetTotp(u: User) {
  const ok = await confirm.ask({
    title: `Turn off two-factor login for ${u.username}?`,
    message:
      'Use this when they have lost their authenticator and recovery codes. They can set it up again after logging in.',
    confirmLabel: 'Turn off',
    destructive: true,
  })
  if (!ok) return
  try {
    await api.post('/api/v1/users/{id}/totp/reset', { version: u.version }, { path: { id: u.id } })
    toast.success(`Two-factor login reset for ${u.username}.`)
  } catch (e) {
    toast.fail(e)
  }
  await load()
}

// Reset password -------------------------------------------------------------------------------
const resetFor = ref<User | null>(null)
const reset = useSubmit()
const newPassword = ref('')
const resetOpen = ref(false)

function openReset(u: User) {
  resetFor.value = u
  newPassword.value = ''
  reset.reset()
  resetOpen.value = true
}

async function submitReset() {
  const u = resetFor.value
  if (!u) return
  const r = await reset.run(() =>
    api.post(
      '/api/v1/users/{id}/password',
      { new_password: newPassword.value, version: u.version },
      { path: { id: u.id } },
    ),
  )
  if (r) {
    toast.success(`Password reset for ${u.username}. Their sessions were ended.`)
    resetOpen.value = false
    newPassword.value = ''
    await load()
  }
}
</script>

<template>
  <div>
    <section class="flex flex-col gap-3">
      <div class="flex items-start justify-between gap-4">
        <p class="text-muted-foreground max-w-prose">
          A global role applies to the whole tree. Viewers look, operators change the monitoring
          configuration and use the controls, administrators also manage users, credentials,
          destinations and global settings. To give someone only part of the tree, leave the global
          role empty and give them a role on a probe, group or device from its Access panel.
        </p>
        <AppButton variant="primary" @click="creating = !creating"
          ><Plus class="size-3.5" aria-hidden="true" /> Add user</AppButton
        >
      </div>

      <form
        v-if="creating"
        class="bg-card border-border grid gap-3 rounded-lg border p-4 sm:grid-cols-2"
        @submit.prevent="submitCreate"
      >
        <div class="sm:col-span-2"><FormError :message="create.summary.value" /></div>
        <FormField
          v-slot="{ id, invalid }"
          label="Username"
          :error="create.field('username')"
          required
          ><AppInput :id="id" v-model="nu.username" :invalid="invalid" autocomplete="off"
        /></FormField>
        <FormField v-slot="{ id }" label="Display name"
          ><AppInput :id="id" v-model="nu.display_name"
        /></FormField>
        <FormField
          v-slot="{ id, invalid }"
          label="Initial password"
          :error="create.field('password')"
          hint="At least 12 characters. They can change it after logging in."
          required
        >
          <AppInput
            :id="id"
            v-model="nu.password"
            type="password"
            autocomplete="new-password"
            :invalid="invalid"
          />
        </FormField>
        <FormField v-slot="{ id }" label="Role"
          ><AppSelect :id="id" v-model="nu.role" :options="ROLES"
        /></FormField>
        <div class="flex gap-2 sm:col-span-2">
          <AppButton type="submit" variant="primary" :loading="create.busy.value"
            >Create user</AppButton
          >
          <AppButton variant="ghost" @click="creating = false">Cancel</AppButton>
        </div>
      </form>

      <StateBlock v-if="loading" state="loading" />
      <StateBlock v-else-if="error" state="error" :message="error.message" @retry="load" />
      <div v-else class="bg-card border-border overflow-x-auto rounded-lg border">
        <table class="w-full min-w-[44rem] text-left" data-testid="users-table">
          <thead>
            <tr class="text-muted-foreground border-border border-b">
              <th class="font-label px-4 py-2 font-normal">User</th>
              <th class="font-label px-2 py-2 font-normal">Global role</th>
              <th class="font-label px-2 py-2 font-normal">Signs in with</th>
              <th class="font-label px-2 py-2 font-normal">Two-factor</th>
              <th class="font-label px-2 py-2 font-normal">State</th>
              <th class="px-2 py-2" />
            </tr>
          </thead>
          <tbody class="divide-border divide-y">
            <tr v-for="u in users" :key="u.id" :class="u.disabled ? 'opacity-60' : ''">
              <td class="px-4 py-2">
                <span class="font-medium">{{ u.username }}</span>
                <span v-if="u.id === session.user?.id" class="text-muted-foreground"> (you)</span>
                <span v-if="u.display_name" class="text-muted-foreground block text-[0.88rem]">{{
                  u.display_name
                }}</span>
              </td>
              <td class="px-2 py-2">
                <AppSelect
                  :model-value="(u.role ?? 'none') as RoleChoice"
                  :options="ROLES"
                  :disabled="u.id === session.user?.id"
                  :aria-label="`Role of ${u.username}`"
                  class="max-w-56"
                  @update:model-value="
                    (v?: RoleChoice) =>
                      v && update(u, { role: roleOf(v) }, `${u.username} is ${roleText(v)}.`)
                  "
                />
              </td>
              <td class="px-2 py-2" data-testid="sign-in">{{ signIn(u) }}</td>
              <td class="px-2 py-2">{{ u.totp_enabled ? 'On' : 'Off' }}</td>
              <td class="px-2 py-2">{{ u.disabled ? 'Disabled' : 'Active' }}</td>
              <td class="px-2 py-2 text-right whitespace-nowrap">
                <AppButton
                  size="sm"
                  variant="ghost"
                  :data-testid="`access-${u.username}`"
                  @click="openAccess(u)"
                  >Access</AppButton
                >
                <AppButton v-if="u.has_password" size="sm" variant="ghost" @click="openReset(u)"
                  >Reset password</AppButton
                >
                <AppButton v-if="u.totp_enabled" size="sm" variant="ghost" @click="resetTotp(u)"
                  >Reset two-factor</AppButton
                >
                <AppButton
                  v-if="u.id !== session.user?.id"
                  size="sm"
                  variant="ghost"
                  @click="toggleDisabled(u)"
                >
                  {{ u.disabled ? 'Enable' : 'Disable' }}
                </AppButton>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <AppDialog
        v-model:open="resetOpen"
        :title="`Reset password for ${resetFor?.username ?? ''}`"
        description="Their other sessions end at once."
        width="sm"
      >
        <form id="reset-form" class="flex flex-col gap-3" @submit.prevent="submitReset">
          <FormError :message="reset.summary.value" />
          <FormField
            v-slot="{ id, invalid }"
            label="New password"
            :error="reset.field('new_password')"
            hint="At least 12 characters."
            required
          >
            <AppInput
              :id="id"
              v-model="newPassword"
              type="password"
              autocomplete="new-password"
              :invalid="invalid"
            />
          </FormField>
        </form>
        <template #footer>
          <AppButton @click="resetOpen = false">Cancel</AppButton>
          <AppButton type="submit" form="reset-form" variant="primary" :loading="reset.busy.value"
            >Reset password</AppButton
          >
        </template>
      </AppDialog>
    </section>
    <UserAccessDialog
      v-if="accessFor"
      v-model:open="accessOpen"
      :user="accessFor"
      :sso-configured="ssoConfigured"
      @changed="load"
    />
    <AllTokensPanel />
  </div>
</template>
