<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Plus, Trash2 } from '@lucide/vue'
import { api, ApiError } from '@/api/client'
import type { OidcGroupMapping, OidcSettings, Role } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import AppSwitch from '@/components/ui/AppSwitch.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { ROLE_LABELS } from '@/lib/access'
import { useSubmit } from '@/lib/useSubmit'
import { useToastStore } from '@/stores/toast'
import { useTreeStore } from '@/stores/tree'

const toast = useToastStore()
const tree = useTreeStore()
const loading = ref(true)
const error = ref<ApiError | null>(null)
const current = ref<OidcSettings | null>(null)

interface Mapping {
  group: string
  /** `root`, or `kind:id` of a probe, group or device. */
  node: string
  role: Role
}

const form = ref({
  enabled: false,
  issuer: '',
  client_id: '',
  client_secret: '',
  display_name: '',
  scopes: 'profile email',
  username_claim: 'preferred_username',
  groups_claim: '',
  jit_provisioning: false,
  require_oidc: false,
  mappings: [] as Mapping[],
})

function fill(c: OidcSettings) {
  current.value = c
  form.value = {
    enabled: c.enabled,
    issuer: c.issuer,
    client_id: c.client_id,
    client_secret: '',
    display_name: c.display_name,
    scopes: c.scopes.join(' '),
    username_claim: c.username_claim,
    groups_claim: c.groups_claim ?? '',
    jit_provisioning: c.jit_provisioning,
    require_oidc: c.require_oidc,
    mappings: c.group_mappings.map((m) => ({
      group: m.group,
      node: m.node_kind === 'root' || !m.node_id ? 'root' : `${m.node_kind}:${m.node_id}`,
      role: m.role,
    })),
  }
}

async function load() {
  try {
    fill(await api.get('/api/v1/settings/oidc'))
    error.value = null
  } catch (e) {
    error.value = e instanceof ApiError ? e : new ApiError(0, null)
  } finally {
    loading.value = false
  }
}
onMounted(() => {
  void load()
  if (!tree.built) void tree.fetch()
})

const nodeOptions = computed(() => {
  const out = [{ value: 'root', label: 'The whole tree' }]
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
        label: `${'  '.repeat(n.depth)}${n.name} (${n.kind})`,
      })
      walk(n.children as typeof nodes)
    }
  }
  walk(tree.roots)
  return out
})
const roleOptions = (['viewer', 'operator', 'admin'] as Role[]).map((r) => ({
  value: r,
  label: ROLE_LABELS[r],
}))

function addMapping() {
  form.value.mappings.push({ group: '', node: 'root', role: 'viewer' })
}

function toApi(m: Mapping): OidcGroupMapping {
  if (m.node === 'root')
    return { group: m.group.trim(), node_kind: 'root', node_id: null, role: m.role }
  const [kind, id] = m.node.split(':')
  return { group: m.group.trim(), node_kind: kind ?? 'root', node_id: id ?? null, role: m.role }
}

const save = useSubmit()
async function submit() {
  const f = form.value
  const r = await save.run(() =>
    api.put('/api/v1/settings/oidc', {
      enabled: f.enabled,
      issuer: f.issuer.trim(),
      client_id: f.client_id.trim(),
      // Empty keeps the stored secret; the field is write-only.
      client_secret: f.client_secret ? f.client_secret : null,
      display_name: f.display_name.trim() || null,
      scopes: f.scopes.split(/\s+/).filter(Boolean),
      username_claim: f.username_claim.trim() || null,
      groups_claim: f.groups_claim.trim() || null,
      jit_provisioning: f.jit_provisioning,
      require_oidc: f.require_oidc,
      group_mappings: f.mappings.map(toApi),
    }),
  )
  if (r) {
    fill(r)
    toast.success('Saved single sign-on.')
  }
}
</script>

<template>
  <section class="flex flex-col gap-4">
    <p class="text-muted-foreground max-w-prose">
      Let people sign in with your OpenID Connect provider. Local logins keep working unless you
      require single sign-on, and break-glass accounts can always use their password.
    </p>
    <StateBlock v-if="loading" state="loading" />
    <StateBlock v-else-if="error" state="error" :message="error.message" @retry="load" />
    <form
      v-else
      class="bg-card border-border flex flex-col gap-4 rounded-lg border p-4"
      data-testid="sso-form"
      @submit.prevent="submit"
    >
      <FormError :message="save.summary.value" />
      <div class="flex items-center gap-3">
        <AppSwitch id="sso-enabled" v-model="form.enabled" />
        <label for="sso-enabled" class="font-medium">Single sign-on is on</label>
      </div>
      <div class="grid gap-3 sm:grid-cols-2">
        <FormField
          v-slot="{ id, invalid }"
          label="Issuer"
          :error="save.field('issuer')"
          hint="The provider's issuer URL. It must use https."
          required
        >
          <AppInput :id="id" v-model="form.issuer" :invalid="invalid" autocomplete="off" />
        </FormField>
        <FormField
          v-slot="{ id, invalid }"
          label="Button text"
          :error="save.field('display_name')"
          hint="Shown as Sign in with ..."
        >
          <AppInput :id="id" v-model="form.display_name" :invalid="invalid" />
        </FormField>
        <FormField
          v-slot="{ id, invalid }"
          label="Client ID"
          :error="save.field('client_id')"
          required
        >
          <AppInput :id="id" v-model="form.client_id" :invalid="invalid" autocomplete="off" />
        </FormField>
        <FormField
          v-slot="{ id, invalid }"
          label="Client secret"
          :error="save.field('client_secret')"
          :hint="
            current?.client_secret_set
              ? 'A secret is stored. Leave empty to keep it.'
              : 'Kept in the credential vault and never shown again.'
          "
        >
          <AppInput
            :id="id"
            v-model="form.client_secret"
            type="password"
            autocomplete="new-password"
            :invalid="invalid"
            data-testid="sso-secret"
          />
        </FormField>
        <FormField
          v-slot="{ id, invalid }"
          label="Scopes"
          :error="save.field('scopes')"
          hint="Asked for besides openid, separated by spaces."
        >
          <AppInput :id="id" v-model="form.scopes" :invalid="invalid" mono />
        </FormField>
        <FormField
          v-slot="{ id, invalid }"
          label="Username claim"
          :error="save.field('username_claim')"
        >
          <AppInput :id="id" v-model="form.username_claim" :invalid="invalid" mono />
        </FormField>
        <FormField
          v-slot="{ id, invalid }"
          label="Groups claim"
          :error="save.field('groups_claim')"
          hint="The claim that lists the user's groups. Needed for group mappings."
        >
          <AppInput :id="id" v-model="form.groups_claim" :invalid="invalid" mono />
        </FormField>
        <FormField v-slot="{ id }" label="Redirect URI" hint="Register this at the provider.">
          <AppInput
            :id="id"
            :model-value="current?.redirect_uri ?? ''"
            readonly
            mono
            data-testid="sso-redirect"
          />
        </FormField>
      </div>

      <div class="flex items-start gap-3">
        <AppSwitch id="sso-jit" v-model="form.jit_provisioning" />
        <label for="sso-jit" class="flex flex-col">
          <span class="font-medium">Create accounts at first sign-in</span>
          <span class="text-muted-foreground text-[0.88rem]"
            >New accounts start with no rights; group mappings or grants give them access. When off,
            only users linked under Users can sign in.</span
          >
        </label>
      </div>
      <div class="flex items-start gap-3">
        <AppSwitch id="sso-require" v-model="form.require_oidc" />
        <label for="sso-require" class="flex flex-col">
          <span class="font-medium">Require single sign-on</span>
          <span class="text-muted-foreground text-[0.88rem]"
            >Password logins are refused except for break-glass accounts. Saving is refused while no
            active break-glass administrator exists.</span
          >
        </label>
      </div>

      <fieldset class="flex flex-col gap-2">
        <legend class="font-label mb-1">Group mappings</legend>
        <p class="text-muted-foreground text-[0.88rem]">
          Each sign-in replaces the grants that came from groups with what the groups claim says
          now. Grants given by hand are not touched.
        </p>
        <FormError :message="save.field('group_mappings') ?? null" />
        <div
          v-for="(m, i) in form.mappings"
          :key="i"
          class="grid items-end gap-2 sm:grid-cols-[1fr_1.4fr_1fr_auto]"
          data-testid="sso-mapping"
        >
          <FormField v-slot="{ id }" label="Group"
            ><AppInput :id="id" v-model="m.group" mono
          /></FormField>
          <FormField v-slot="{ id }" label="On"
            ><AppSelect :id="id" v-model="m.node" :options="nodeOptions"
          /></FormField>
          <FormField v-slot="{ id }" label="Role"
            ><AppSelect :id="id" v-model="m.role" :options="roleOptions"
          /></FormField>
          <AppButton
            variant="ghost"
            :aria-label="`Remove mapping for ${m.group || 'new group'}`"
            @click="form.mappings.splice(i, 1)"
          >
            <Trash2 class="size-3.5" aria-hidden="true" />
          </AppButton>
        </div>
        <div>
          <AppButton size="sm" @click="addMapping"
            ><Plus class="size-3.5" aria-hidden="true" /> Add mapping</AppButton
          >
        </div>
      </fieldset>

      <div>
        <AppButton type="submit" variant="primary" :loading="save.busy.value">Save</AppButton>
      </div>
    </form>
  </section>
</template>
