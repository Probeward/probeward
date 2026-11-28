<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api } from '@/api/client'
import type { LoginProviders } from '@/api/types'
import { useRoute, useRouter } from 'vue-router'
import AppButton from '@/components/ui/AppButton.vue'
import AppInput from '@/components/ui/AppInput.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import { safeNext } from '@/router'
import { useSubmit } from '@/lib/useSubmit'
import { ssoErrorMessage, startUrl } from '@/lib/sso'
import { useSessionStore } from '@/stores/session'
import AuthLayout from './AuthLayout.vue'

const session = useSessionStore()
const router = useRouter()
const route = useRoute()
const form = useSubmit()

const username = ref('')
const password = ref('')
const code = ref('')
const recovery = ref('')
const useRecovery = ref(false)

const needsSecondFactor = computed(() => session.state === 'second_factor')

const providers = ref<LoginProviders | null>(null)
onMounted(async () => {
  try {
    providers.value = await api.get('/api/v1/auth/providers')
  } catch {
    // Without the list the password form is still there.
  }
})
const nextPath = computed(() =>
  typeof route.query.next === 'string' && safeNext(route.query.next) ? route.query.next : null,
)
const ssoHref = computed(() =>
  providers.value?.oidc ? startUrl(providers.value.oidc.start_url, nextPath.value) : null,
)
const ssoError = computed(() =>
  typeof route.query.oidc_error === 'string' ? ssoErrorMessage(route.query.oidc_error) : null,
)

async function afterLogin() {
  if (!session.isAuthenticated) return
  const next =
    typeof route.query.next === 'string' && safeNext(route.query.next) ? route.query.next : '/tree'
  await router.replace(next)
}

async function submitPassword() {
  await form.run(() => session.login(username.value.trim(), password.value))
  await afterLogin()
}

async function submitSecondFactor() {
  await form.run(() =>
    session.secondFactor(
      useRecovery.value ? { recovery_code: recovery.value.trim() } : { code: code.value.trim() },
    ),
  )
  await afterLogin()
}

function startOver() {
  session.state = 'anonymous'
  password.value = ''
  code.value = ''
  recovery.value = ''
  form.reset()
}
</script>

<template>
  <AuthLayout
    :title="needsSecondFactor ? 'Second factor' : 'Log in'"
    :subtitle="
      needsSecondFactor
        ? useRecovery
          ? 'Enter one of your recovery codes. Each works once.'
          : 'Enter the six-digit code from your authenticator app.'
        : undefined
    "
  >
    <div v-if="!needsSecondFactor && (ssoHref || ssoError)" class="mb-4 flex flex-col gap-3">
      <FormError :message="ssoError" data-testid="sso-error" />
      <a
        v-if="ssoHref && providers?.oidc"
        :href="ssoHref"
        class="bg-primary text-primary-foreground inline-flex h-9 items-center justify-center rounded-md px-4 font-medium hover:opacity-90"
        data-testid="sso-login"
        >Sign in with {{ providers.oidc.display_name }}</a
      >
      <p
        v-if="ssoHref && providers && !providers.password_for_everyone"
        class="text-muted-foreground text-[0.88rem]"
      >
        Password login is kept for break-glass accounts.
      </p>
      <div v-if="ssoHref" class="text-muted-foreground flex items-center gap-3 text-[0.88rem]">
        <span class="bg-border h-px flex-1" />or with a password<span
          class="bg-border h-px flex-1"
        />
      </div>
    </div>
    <form v-if="!needsSecondFactor" class="flex flex-col gap-3" @submit.prevent="submitPassword">
      <FormError :message="form.summary.value" />
      <FormField v-slot="{ id, invalid }" label="Username" :error="form.field('username')">
        <AppInput :id="id" v-model="username" autocomplete="username" :invalid="invalid" />
      </FormField>
      <FormField v-slot="{ id, invalid }" label="Password" :error="form.field('password')">
        <AppInput
          :id="id"
          v-model="password"
          type="password"
          autocomplete="current-password"
          :invalid="invalid"
        />
      </FormField>
      <AppButton
        type="submit"
        :variant="ssoHref ? 'secondary' : 'primary'"
        :loading="form.busy.value"
        >Log in</AppButton
      >
    </form>

    <form v-else class="flex flex-col gap-3" @submit.prevent="submitSecondFactor">
      <FormError :message="form.error.value?.message ?? null" />
      <FormField v-if="!useRecovery" v-slot="{ id }" label="Authenticator code">
        <AppInput :id="id" v-model="code" autocomplete="one-time-code" mono placeholder="123456" />
      </FormField>
      <FormField v-else v-slot="{ id }" label="Recovery code">
        <AppInput :id="id" v-model="recovery" autocomplete="off" mono />
      </FormField>
      <AppButton type="submit" variant="primary" :loading="form.busy.value">Continue</AppButton>
      <div class="flex justify-between">
        <button
          type="button"
          class="text-foreground underline underline-offset-2"
          @click="useRecovery = !useRecovery"
        >
          {{ useRecovery ? 'Use an authenticator code' : 'Use a recovery code' }}
        </button>
        <button type="button" class="text-muted-foreground underline" @click="startOver">
          Start over
        </button>
      </div>
    </form>
  </AuthLayout>
</template>
