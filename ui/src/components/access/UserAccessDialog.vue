<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import { Trash2 } from '@lucide/vue'
import { api, ApiError } from '@/api/client'
import type { Grant, User } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSwitch from '@/components/ui/AppSwitch.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { ROLE_LABELS, ROLE_MEANING } from '@/lib/access'
import { grantSourceText, grantTarget } from '@/lib/grants'
import { useSubmit } from '@/lib/useSubmit'
import { useConfirmStore } from '@/stores/confirm'
import { useToastStore } from '@/stores/toast'

// One user's access: every grant they hold and where it came from, and how they sign in.
// Grants on parts of the tree are made from the node's Access panel, where the node is chosen.
const props = defineProps<{ user: User; ssoConfigured: boolean }>()
const open = defineModel<boolean>('open', { default: false })
const emit = defineEmits<{ changed: [] }>()

const toast = useToastStore()
const confirm = useConfirmStore()
const grants = ref<Grant[]>([])
const loading = ref(false)
const error = ref<ApiError | null>(null)

async function load() {
  loading.value = true
  try {
    grants.value = await api.get('/api/v1/users/{id}/grants', { path: { id: props.user.id } })
    error.value = null
  } catch (e) {
    error.value = e instanceof ApiError ? e : new ApiError(0, null)
  } finally {
    loading.value = false
  }
}

const subject = ref('')
const breakGlass = ref(false)
watch(
  () => [open.value, props.user] as const,
  ([o, u]) => {
    if (!o) return
    subject.value = u.sso_subject ?? ''
    breakGlass.value = u.break_glass
    save.reset()
    void load()
  },
  { immediate: true },
)

const save = useSubmit()
const dirty = computed(
  () =>
    subject.value.trim() !== (props.user.sso_subject ?? '') ||
    breakGlass.value !== props.user.break_glass,
)

async function submit() {
  const body: { version: number; break_glass?: boolean; sso_subject?: string | null } = {
    version: props.user.version,
  }
  if (breakGlass.value !== props.user.break_glass) body.break_glass = breakGlass.value
  if (props.ssoConfigured && subject.value.trim() !== (props.user.sso_subject ?? ''))
    body.sso_subject = subject.value.trim() || null
  const r = await save.run(() =>
    api.patch('/api/v1/users/{id}', body, { path: { id: props.user.id } }),
  )
  if (r) {
    toast.success(`Saved how ${props.user.username} signs in.`)
    emit('changed')
  }
}

async function remove(g: Grant) {
  if (!g.id) return
  const ok = await confirm.ask({
    title: `Remove ${props.user.username}'s access to ${g.node_name}?`,
    message: 'They lose it at once, on the node and everything below it.',
    confirmLabel: 'Remove',
    destructive: true,
  })
  if (!ok) return
  try {
    await api.delete('/api/v1/grants/{id}', { path: { id: g.id } })
    toast.success(`Removed ${props.user.username}'s access to ${g.node_name}.`)
    await load()
    emit('changed')
  } catch (e) {
    toast.fail(e)
  }
}
</script>

<template>
  <AppDialog
    v-model:open="open"
    :title="`Access for ${user.username}`"
    description="A grant gives a role on a node and everything below it. The highest role along the way counts."
    width="lg"
  >
    <div class="flex flex-col gap-4" data-testid="user-access">
      <section class="flex flex-col gap-2">
        <h3 class="font-label">Grants</h3>
        <StateBlock v-if="loading && !grants.length" state="loading" />
        <StateBlock v-else-if="error" state="error" :message="error.message" @retry="load" />
        <p v-else-if="!grants.length" class="text-muted-foreground">
          No grants. {{ user.username }} sees nothing until they get one: open a probe, group or
          device and use its Access panel, or give them a global role.
        </p>
        <ul v-else class="divide-border divide-y" data-testid="user-grants">
          <li
            v-for="g in grants"
            :key="g.id ?? `global-${g.role}`"
            class="flex items-start gap-3 py-2"
          >
            <div class="min-w-0 flex-1">
              <p>
                <span class="font-medium">{{ ROLE_LABELS[g.role] }}</span>
                on
                <RouterLink
                  v-if="grantTarget(g)"
                  :to="grantTarget(g)!"
                  class="font-medium hover:underline"
                  >{{ g.node_name }}</RouterLink
                >
                <span v-else class="font-medium">{{ g.node_name }}</span>
              </p>
              <p class="text-muted-foreground text-[0.88rem]">
                {{ ROLE_MEANING[g.role] }}. {{ grantSourceText(g) }}
              </p>
            </div>
            <AppButton
              v-if="g.id && g.source === 'manual'"
              size="sm"
              variant="ghost"
              :aria-label="`Remove access to ${g.node_name}`"
              @click="remove(g)"
            >
              <Trash2 class="size-3.5" aria-hidden="true" />
            </AppButton>
          </li>
        </ul>
      </section>

      <form id="user-signin" class="flex flex-col gap-3" @submit.prevent="submit">
        <h3 class="font-label">Signing in</h3>
        <FormError :message="save.summary.value" />
        <FormField
          v-if="ssoConfigured"
          v-slot="{ id, invalid }"
          label="Single sign-on subject"
          :error="save.field('sso_subject')"
          hint="The user's subject (sub) at the provider. Linking lets them use single sign-on without being provisioned. Empty removes the link."
        >
          <AppInput
            :id="id"
            v-model="subject"
            :invalid="invalid"
            autocomplete="off"
            data-testid="sso-subject"
          />
        </FormField>
        <div class="flex items-start gap-3">
          <AppSwitch id="break-glass" v-model="breakGlass" data-testid="break-glass" />
          <label for="break-glass" class="flex flex-col">
            <span class="font-medium">Break-glass account</span>
            <span class="text-muted-foreground text-[0.88rem]"
              >May sign in with a password even when single sign-on is required. Keep one
              administrator like this for when the provider is down.</span
            >
          </label>
        </div>
      </form>
    </div>
    <template #footer>
      <AppButton @click="open = false">Close</AppButton>
      <AppButton
        type="submit"
        form="user-signin"
        variant="primary"
        :disabled="!dirty"
        :loading="save.busy.value"
        >Save</AppButton
      >
    </template>
  </AppDialog>
</template>
