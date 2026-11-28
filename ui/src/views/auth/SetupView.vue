<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import AppButton from '@/components/ui/AppButton.vue'
import AppInput from '@/components/ui/AppInput.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import { useSubmit } from '@/lib/useSubmit'
import { useSessionStore } from '@/stores/session'
import AuthLayout from './AuthLayout.vue'

const session = useSessionStore()
const router = useRouter()
const form = useSubmit()

const username = ref('admin')
const displayName = ref('')
const password = ref('')
const confirm = ref('')
const mismatch = ref('')

async function submit() {
  mismatch.value = password.value === confirm.value ? '' : 'The passwords do not match.'
  if (mismatch.value) return
  const ok = await form.run(() =>
    session.setup(username.value.trim(), password.value, displayName.value.trim()),
  )
  if (ok !== undefined || session.isAuthenticated) await router.replace({ name: 'discovery' })
}
</script>

<template>
  <AuthLayout
    title="Set up Probeward"
    subtitle="Create the administrator account. This page appears only until the first account exists."
  >
    <form class="flex flex-col gap-3" novalidate @submit.prevent="submit">
      <FormError :message="form.summary.value" />
      <FormField
        v-slot="{ id, invalid, describedby }"
        label="Username"
        :error="form.field('username')"
        required
      >
        <AppInput
          :id="id"
          v-model="username"
          autocomplete="username"
          :invalid="invalid"
          :aria-describedby="describedby"
        />
      </FormField>
      <FormField v-slot="{ id }" label="Display name" hint="Optional.">
        <AppInput :id="id" v-model="displayName" autocomplete="name" />
      </FormField>
      <FormField
        v-slot="{ id, invalid, describedby }"
        label="Password"
        :error="form.field('password')"
        hint="Use at least 12 characters."
        required
      >
        <AppInput
          :id="id"
          v-model="password"
          type="password"
          autocomplete="new-password"
          :invalid="invalid"
          :aria-describedby="describedby"
        />
      </FormField>
      <FormField v-slot="{ id, invalid }" label="Repeat the password" :error="mismatch" required>
        <AppInput
          :id="id"
          v-model="confirm"
          type="password"
          autocomplete="new-password"
          :invalid="invalid"
        />
      </FormField>
      <AppButton type="submit" variant="primary" :loading="form.busy.value"
        >Create administrator</AppButton
      >
    </form>
  </AuthLayout>
</template>
