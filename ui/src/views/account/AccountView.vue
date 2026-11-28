<script setup lang="ts">
import { ref } from 'vue'
import { renderSVG } from 'uqr'
import { api } from '@/api/client'
import AppButton from '@/components/ui/AppButton.vue'
import AppInput from '@/components/ui/AppInput.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import ApiTokensCard from '@/components/tokens/ApiTokensCard.vue'
import { useSubmit } from '@/lib/useSubmit'
import { useCrumbs } from '@/stores/layout'
import { useSessionStore } from '@/stores/session'
import { useToastStore } from '@/stores/toast'
import { useConfirmStore } from '@/stores/confirm'

useCrumbs(() => [{ label: 'Account' }])

const session = useSessionStore()
const toast = useToastStore()
const confirm = useConfirmStore()

// Password ---------------------------------------------------------------------------------
const pw = useSubmit()
const current = ref('')
const next = ref('')
const again = ref('')
const mismatch = ref('')

async function changePassword() {
  mismatch.value = next.value === again.value ? '' : 'The passwords do not match.'
  if (mismatch.value) return
  const r = await pw.run(() =>
    api.post('/api/v1/auth/password', {
      current_password: current.value,
      new_password: next.value,
    }),
  )
  if (r) {
    session.accept(r)
    current.value = next.value = again.value = ''
    toast.success('Password changed. Other sessions were logged out.')
  }
}

// Two-factor ---------------------------------------------------------------------------------
const tf = useSubmit()
const tfPassword = ref('')
const enrolment = ref<{ secret: string; provisioning_uri: string } | null>(null)
const qr = ref('')
const confirmCode = ref('')
const recoveryCodes = ref<string[] | null>(null)

async function startEnrol() {
  const r = await tf.run(() => api.post('/api/v1/auth/totp/enrol', { password: tfPassword.value }))
  if (r) {
    enrolment.value = r
    // Drawn locally: the setup URI never leaves the browser.
    qr.value = `data:image/svg+xml;utf8,${encodeURIComponent(renderSVG(r.provisioning_uri, { border: 2 }))}`
    tfPassword.value = ''
  }
}

async function confirmEnrol() {
  const r = await tf.run(() =>
    api.post('/api/v1/auth/totp/confirm', { code: confirmCode.value.trim() }),
  )
  if (r) {
    recoveryCodes.value = r.recovery_codes
    enrolment.value = null
    confirmCode.value = ''
    if (session.user) session.user = { ...session.user, totp_enabled: true }
  }
}

async function disable() {
  const ok = await confirm.ask({
    title: 'Turn off two-factor login?',
    message: 'Logging in will need only your password.',
    confirmLabel: 'Turn off',
    destructive: true,
  })
  if (!ok) return
  const r = await tf.run(() =>
    api.post('/api/v1/auth/totp/disable', { password: tfPassword.value }),
  )
  if (r) {
    if (session.user) session.user = { ...session.user, totp_enabled: false }
    tfPassword.value = ''
    toast.success('Two-factor login is off.')
  }
}

async function regenerate() {
  const r = await tf.run(() =>
    api.post('/api/v1/auth/recovery-codes', { password: tfPassword.value }),
  )
  if (r) {
    recoveryCodes.value = r.recovery_codes
    tfPassword.value = ''
  }
}
</script>

<template>
  <div class="mx-auto flex max-w-2xl flex-col gap-6 p-6">
    <h1 class="text-[1.25rem] font-semibold">Account</h1>

    <section id="password" class="bg-card border-border rounded-lg border p-4">
      <h2 class="font-label mb-3">Change password</h2>
      <form class="flex max-w-sm flex-col gap-3" @submit.prevent="changePassword">
        <FormError :message="pw.summary.value" />
        <FormField
          v-slot="{ id, invalid }"
          label="Current password"
          :error="pw.field('current_password')"
        >
          <AppInput
            :id="id"
            v-model="current"
            type="password"
            autocomplete="current-password"
            :invalid="invalid"
          />
        </FormField>
        <FormField
          v-slot="{ id, invalid }"
          label="New password"
          :error="pw.field('new_password')"
          hint="At least 12 characters."
        >
          <AppInput
            :id="id"
            v-model="next"
            type="password"
            autocomplete="new-password"
            :invalid="invalid"
          />
        </FormField>
        <FormField v-slot="{ id, invalid }" label="Repeat the new password" :error="mismatch">
          <AppInput
            :id="id"
            v-model="again"
            type="password"
            autocomplete="new-password"
            :invalid="invalid"
          />
        </FormField>
        <div>
          <AppButton type="submit" variant="primary" :loading="pw.busy.value"
            >Change password</AppButton
          >
        </div>
      </form>
    </section>

    <section id="two-factor" class="bg-card border-border rounded-lg border p-4">
      <h2 class="font-label mb-3">Two-factor login</h2>
      <FormError :message="tf.error.value?.message ?? null" />

      <div v-if="recoveryCodes" class="mt-2 flex flex-col gap-2" data-testid="recovery-codes">
        <p class="font-medium">Save these recovery codes now.</p>
        <p class="text-muted-foreground">
          Each works once if you lose your authenticator. They are shown only this time.
        </p>
        <ul class="bg-muted grid grid-cols-2 gap-1 rounded-md p-3 font-mono">
          <li v-for="c in recoveryCodes" :key="c">{{ c }}</li>
        </ul>
        <div><AppButton @click="recoveryCodes = null">I have saved them</AppButton></div>
      </div>

      <div v-else-if="enrolment" class="mt-2 flex flex-col gap-3">
        <p>Scan this code with an authenticator app, then enter the six-digit code it shows.</p>
        <img
          :src="qr"
          class="size-44 rounded-md bg-white p-1"
          alt="QR code for the authenticator app"
          data-testid="totp-qr"
        />
        <p class="text-muted-foreground">
          Cannot scan it? Enter this key by hand:
          <span class="text-foreground font-mono">{{ enrolment.secret }}</span>
        </p>
        <form class="flex max-w-xs items-end gap-2" @submit.prevent="confirmEnrol">
          <FormField v-slot="{ id }" label="Code" class="flex-1">
            <AppInput
              :id="id"
              v-model="confirmCode"
              mono
              autocomplete="one-time-code"
              placeholder="123456"
            />
          </FormField>
          <AppButton type="submit" variant="primary" :loading="tf.busy.value">Turn on</AppButton>
        </form>
      </div>

      <div v-else class="mt-2 flex max-w-sm flex-col gap-3">
        <p>
          Two-factor login is
          <strong>{{ session.user?.totp_enabled ? 'on' : 'off' }}</strong>
          for your account.
        </p>
        <FormField v-slot="{ id }" label="Confirm with your password">
          <AppInput :id="id" v-model="tfPassword" type="password" autocomplete="current-password" />
        </FormField>
        <div class="flex gap-2">
          <AppButton
            v-if="!session.user?.totp_enabled"
            variant="primary"
            :loading="tf.busy.value"
            @click="startEnrol"
          >
            Set up two-factor login
          </AppButton>
          <template v-else>
            <AppButton :loading="tf.busy.value" @click="regenerate">New recovery codes</AppButton>
            <AppButton variant="destructive" @click="disable">Turn off</AppButton>
          </template>
        </div>
      </div>
    </section>

    <ApiTokensCard />
  </div>
</template>
