<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { api } from '@/api/client'
import type { Credential, CredentialValue, WindowsAuth } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import { useSubmit } from '@/lib/useSubmit'
import { useCatalogStore } from '@/stores/catalog'
import { useToastStore } from '@/stores/toast'

type Kind = CredentialValue['kind']

// Create a credential, or replace the value (and optionally the name) of an existing one. The
// stored value is never sent back by the API, so the form for a replacement starts empty.
const props = defineProps<{
  existing?: Credential
  /** Which kinds may be chosen when creating. */
  kinds?: Kind[]
  /** Pre-filled name when creating. */
  suggestedName?: string
}>()
const emit = defineEmits<{ close: []; saved: [credential: Credential] }>()

const open = ref(true)
watch(open, (v) => !v && emit('close'))

const ALL: { value: Kind; label: string }[] = [
  { value: 'snmp_v2c', label: 'SNMP v1/v2c community' },
  { value: 'snmp_v3', label: 'SNMP v3' },
  { value: 'ssh_password', label: 'SSH password' },
  { value: 'ssh_key', label: 'SSH key' },
  { value: 'smtp', label: 'SMTP login' },
  { value: 'login', label: 'Login (mail, FTP or MQTT)' },
  { value: 'secret', label: 'Secret URL or token' },
  { value: 'windows', label: 'Windows (WinRM)' },
  { value: 'radius', label: 'RADIUS login' },
  { value: 'vsphere', label: 'VMware vSphere' },
  { value: 'tls_client', label: 'TLS client certificate (Docker)' },
  { value: 'aws', label: 'AWS access key' },
  { value: 'kubernetes', label: 'Kubernetes service account' },
]
const kindOptions = computed(() => ALL.filter((k) => !props.kinds || props.kinds.includes(k.value)))

const form = useSubmit()
const toast = useToastStore()
const catalog = useCatalogStore()

const kind = ref<Kind>(
  (props.existing?.kind as Kind | undefined) ?? kindOptions.value[0]?.value ?? 'snmp_v2c',
)
const name = ref(props.existing?.name ?? props.suggestedName ?? '')
const v = reactive({
  community: '',
  username: '',
  password: '',
  level: 'auth_priv' as 'no_auth_no_priv' | 'auth_no_priv' | 'auth_priv',
  auth_protocol: 'sha256' as 'md5' | 'sha1' | 'sha256' | 'sha512',
  auth_password: '',
  priv_protocol: 'aes128' as 'des' | 'aes128' | 'aes256',
  priv_password: '',
  private_key: '',
  passphrase: '',
  value: '',
  domain: '',
  realm: '',
  kdc: '',
  shared_secret: '',
  certificate: '',
  ca_certificate: '',
  access_key_id: '',
  secret_access_key: '',
  session_token: '',
  token: '',
  auth: 'negotiate' as WindowsAuth,
  tls_accept_self_signed: false,
})
const replacing = computed(() => Boolean(props.existing))
/** One CIDR range per line or separated by commas; empty means no limit. */
const ranges = ref((props.existing?.allowed_ranges ?? []).join('\n'))
const rangeList = (): string[] | null => {
  const l = ranges.value.split(/[\s,]+/).filter(Boolean)
  return l.length ? l : null
}
const replaceValue = ref(!props.existing)
/** Only SSH credentials can go to a Warden, so other kinds send no field at all. */
const wardenRelease = ref(props.existing?.warden_release ?? false)
const isSsh = computed(() => kind.value === 'ssh_password' || kind.value === 'ssh_key')
const releaseField = () => (isSsh.value ? { warden_release: wardenRelease.value } : {})

const SECRET_LABEL = 'Secret value'

function build(): CredentialValue {
  switch (kind.value) {
    case 'snmp_v2c':
      return { kind: 'snmp_v2c', community: v.community }
    case 'snmp_v3':
      return {
        kind: 'snmp_v3',
        username: v.username,
        level: v.level,
        auth_protocol: v.level === 'no_auth_no_priv' ? null : v.auth_protocol,
        auth_password: v.level === 'no_auth_no_priv' ? null : v.auth_password,
        priv_protocol: v.level === 'auth_priv' ? v.priv_protocol : null,
        priv_password: v.level === 'auth_priv' ? v.priv_password : null,
      }
    case 'ssh_password':
      return { kind: 'ssh_password', username: v.username, password: v.password }
    case 'ssh_key':
      return {
        kind: 'ssh_key',
        username: v.username,
        private_key: v.private_key,
        passphrase: v.passphrase || null,
      }
    case 'smtp':
      return { kind: 'smtp', username: v.username, password: v.password }
    case 'login':
      return { kind: 'login', username: v.username, password: v.password }
    case 'vsphere':
      return { kind: 'vsphere', username: v.username, password: v.password }
    case 'tls_client':
      return {
        kind: 'tls_client',
        certificate: v.certificate,
        private_key: v.private_key,
        ca_certificate: v.ca_certificate.trim() || null,
      }
    case 'aws':
      return {
        kind: 'aws',
        access_key_id: v.access_key_id.trim(),
        secret_access_key: v.secret_access_key.trim(),
        session_token: v.session_token.trim() || null,
      }
    case 'kubernetes':
      return {
        kind: 'kubernetes',
        token: v.token.trim(),
        ca_certificate: v.ca_certificate.trim() || null,
      }
    case 'windows':
      if (v.auth === 'service_account')
        return { kind: 'windows', auth: 'service_account', username: '', password: '' }
      return {
        kind: 'windows',
        username: v.username,
        password: v.password,
        domain: v.domain.trim() || null,
        realm: v.realm.trim() || null,
        kdc: v.kdc.trim() || null,
        auth: v.auth,
        tls_accept_self_signed: v.tls_accept_self_signed,
      }
    case 'radius':
      return {
        kind: 'radius',
        shared_secret: v.shared_secret,
        username: v.username,
        password: v.password,
      }
    default:
      return { kind: 'secret', value: v.value }
  }
}

async function submit() {
  const r = await form.run(async () => {
    if (props.existing) {
      return api.patch(
        '/api/v1/credentials/{id}',
        {
          name: name.value.trim(),
          credential: replaceValue.value ? build() : null,
          allowed_ranges: rangeList(),
          ...releaseField(),
        },
        { path: { id: props.existing.id } },
      )
    }
    return api.post('/api/v1/credentials', {
      name: name.value.trim(),
      credential: build(),
      allowed_ranges: rangeList(),
      ...releaseField(),
    })
  })
  if (r) {
    toast.success(
      props.existing
        ? 'Credential updated.'
        : `Saved credential ${r.name}. Its value will not be shown again.`,
    )
    await catalog.fetchCredentials()
    // Clear the secrets from memory as soon as they have been sent.
    Object.assign(v, {
      community: '',
      password: '',
      auth_password: '',
      priv_password: '',
      private_key: '',
      passphrase: '',
      value: '',
      certificate: '',
      ca_certificate: '',
    })
    emit('saved', r)
    open.value = false
  }
}
</script>

<template>
  <AppDialog
    v-model:open="open"
    :title="existing ? `Replace ${existing.name}` : 'Add credential'"
    width="md"
  >
    <form
      id="credential-form"
      class="flex flex-col gap-3"
      autocomplete="off"
      @submit.prevent="submit"
    >
      <p
        class="border-border text-muted-foreground rounded-md border border-dashed p-2"
        data-testid="write-only-note"
      >
        Values are stored encrypted and never shown again, not even to administrators. To change
        one, replace it.
      </p>
      <FormError :message="form.summary.value" />
      <FormField v-slot="{ id, invalid }" label="Name" :error="form.field('name')" required>
        <AppInput :id="id" v-model="name" :invalid="invalid" placeholder="Read-only SNMP, site A" />
      </FormField>
      <FormField v-if="!existing && kindOptions.length > 1" v-slot="{ id }" label="Kind">
        <AppSelect :id="id" v-model="kind" :options="kindOptions" />
      </FormField>
      <p v-else-if="existing" class="text-muted-foreground">
        Kind: <span class="font-mono">{{ existing.kind }}</span>
      </p>

      <div v-if="existing" class="flex items-center gap-2">
        <input
          id="replace-value"
          v-model="replaceValue"
          type="checkbox"
          class="accent-[var(--primary)]"
        />
        <label for="replace-value">Replace the stored value</label>
      </div>

      <template v-if="replaceValue">
        <FormField
          v-if="kind === 'snmp_v2c'"
          v-slot="{ id, invalid }"
          label="Community"
          :error="form.field('community')"
          required
        >
          <AppInput
            :id="id"
            v-model="v.community"
            type="password"
            autocomplete="off"
            mono
            :invalid="invalid"
          />
        </FormField>

        <template v-if="kind === 'snmp_v3'">
          <FormField
            v-slot="{ id, invalid }"
            label="User name"
            :error="form.field('username')"
            required
          >
            <AppInput :id="id" v-model="v.username" :invalid="invalid" autocomplete="off" />
          </FormField>
          <FormField v-slot="{ id }" label="Security level">
            <AppSelect
              :id="id"
              v-model="v.level"
              :options="[
                { value: 'no_auth_no_priv', label: 'No authentication, no privacy' },
                { value: 'auth_no_priv', label: 'Authentication, no privacy' },
                { value: 'auth_priv', label: 'Authentication and privacy' },
              ]"
            />
          </FormField>
          <template v-if="v.level !== 'no_auth_no_priv'">
            <FormField v-slot="{ id }" label="Authentication protocol">
              <AppSelect
                :id="id"
                v-model="v.auth_protocol"
                :options="
                  ['md5', 'sha1', 'sha256', 'sha512'].map((x) => ({
                    value: x as 'md5',
                    label: x.toUpperCase(),
                  }))
                "
              />
            </FormField>
            <FormField
              v-slot="{ id, invalid }"
              label="Authentication password"
              :error="form.field('auth_password')"
            >
              <AppInput
                :id="id"
                v-model="v.auth_password"
                type="password"
                autocomplete="off"
                :invalid="invalid"
              />
            </FormField>
          </template>
          <template v-if="v.level === 'auth_priv'">
            <FormField v-slot="{ id }" label="Privacy protocol">
              <AppSelect
                :id="id"
                v-model="v.priv_protocol"
                :options="
                  ['des', 'aes128', 'aes256'].map((x) => ({
                    value: x as 'des',
                    label: x.toUpperCase(),
                  }))
                "
              />
            </FormField>
            <FormField
              v-slot="{ id, invalid }"
              label="Privacy password"
              :error="form.field('priv_password')"
            >
              <AppInput
                :id="id"
                v-model="v.priv_password"
                type="password"
                autocomplete="off"
                :invalid="invalid"
              />
            </FormField>
          </template>
        </template>

        <template
          v-if="
            kind === 'ssh_password' || kind === 'smtp' || kind === 'vsphere' || kind === 'login'
          "
        >
          <FormField
            v-slot="{ id, invalid }"
            label="User name"
            :error="form.field('username')"
            :hint="
              kind === 'vsphere'
                ? 'A local ESXi user, or user@domain in vCenter. A read-only role is enough.'
                : undefined
            "
            required
          >
            <AppInput :id="id" v-model="v.username" :invalid="invalid" autocomplete="off" />
          </FormField>
          <FormField
            v-slot="{ id, invalid }"
            label="Password"
            :error="form.field('password')"
            required
          >
            <AppInput
              :id="id"
              v-model="v.password"
              type="password"
              autocomplete="new-password"
              :invalid="invalid"
            />
          </FormField>
        </template>

        <template v-if="kind === 'aws'">
          <FormField
            v-slot="{ id, invalid }"
            label="Access key id"
            :error="form.field('access_key_id')"
            hint="The IAM user needs only cloudwatch:GetMetricData and cloudwatch:ListMetrics."
            required
          >
            <AppInput
              :id="id"
              v-model="v.access_key_id"
              type="password"
              autocomplete="off"
              mono
              :invalid="invalid"
            />
          </FormField>
          <FormField
            v-slot="{ id, invalid }"
            label="Secret access key"
            :error="form.field('secret_access_key')"
            required
          >
            <AppInput
              :id="id"
              v-model="v.secret_access_key"
              type="password"
              autocomplete="new-password"
              mono
              :invalid="invalid"
            />
          </FormField>
          <FormField
            v-slot="{ id, invalid }"
            label="Session token"
            :error="form.field('session_token')"
            hint="Only for temporary credentials. They expire, and then the sensors fail until a new token is put here."
          >
            <AppInput
              :id="id"
              v-model="v.session_token"
              type="password"
              autocomplete="off"
              mono
              :invalid="invalid"
            />
          </FormField>
        </template>

        <template v-if="kind === 'radius'">
          <FormField
            v-slot="{ id, invalid }"
            label="Shared secret"
            :error="form.field('shared_secret')"
            hint="The secret the RADIUS server has configured for this probe's address."
            required
          >
            <AppInput
              :id="id"
              v-model="v.shared_secret"
              type="password"
              autocomplete="new-password"
              mono
              :invalid="invalid"
            />
          </FormField>
          <FormField
            v-slot="{ id, invalid }"
            label="User name"
            :error="form.field('username')"
            hint="The account the sensor tries to log in as."
            required
          >
            <AppInput :id="id" v-model="v.username" :invalid="invalid" autocomplete="off" />
          </FormField>
          <FormField
            v-slot="{ id, invalid }"
            label="Password"
            :error="form.field('password')"
            hint="For a check that a login is refused, enter a wrong password here and set the sensor to expect a reject."
            required
          >
            <AppInput
              :id="id"
              v-model="v.password"
              type="password"
              autocomplete="new-password"
              :invalid="invalid"
            />
          </FormField>
        </template>

        <template v-if="kind === 'windows'">
          <FormField v-slot="{ id }" label="Authentication">
            <AppSelect
              :id="id"
              v-model="v.auth"
              :options="[
                { value: 'negotiate', label: 'Kerberos with a realm, NTLM without' },
                { value: 'kerberos', label: 'Kerberos only' },
                { value: 'ntlm', label: 'NTLM only' },
                { value: 'basic', label: 'Basic (HTTPS only)' },
                { value: 'service_account', label: 'The Windows probe\'s own service account' },
              ]"
            />
          </FormField>
          <p
            v-if="v.auth === 'service_account'"
            class="text-muted-foreground text-[0.9rem]"
            data-testid="service-account-hint"
          >
            No password is stored. A Windows probe connects over native WMI as the account its
            service runs as: the machine itself, or a domain account you set for the service. It
            works only for devices with native WMI under a Windows probe.
          </p>
          <FormField
            v-if="v.auth !== 'service_account'"
            v-slot="{ id, invalid }"
            label="User name"
            :error="form.field('username')"
            hint="A read-only account; see the Windows setup guide for the groups it needs."
            required
          >
            <AppInput
              :id="id"
              v-model="v.username"
              :invalid="invalid"
              autocomplete="off"
              placeholder="monitor"
            />
          </FormField>
          <FormField
            v-if="v.auth !== 'service_account'"
            v-slot="{ id, invalid }"
            label="Password"
            :error="form.field('password')"
            required
          >
            <AppInput
              :id="id"
              v-model="v.password"
              type="password"
              autocomplete="new-password"
              :invalid="invalid"
            />
          </FormField>
          <FormField
            v-if="v.auth !== 'kerberos' && v.auth !== 'service_account'"
            v-slot="{ id, invalid }"
            label="Domain"
            :error="form.field('domain')"
            hint="For NTLM with a domain account. Leave empty for a local account."
          >
            <AppInput :id="id" v-model="v.domain" :invalid="invalid" placeholder="EXAMPLE" />
          </FormField>
          <template v-if="v.auth === 'negotiate' || v.auth === 'kerberos'">
            <FormField
              v-slot="{ id, invalid }"
              label="Kerberos realm"
              :error="form.field('realm')"
              hint="The domain's DNS name in capitals. Setting it makes Probeward use Kerberos."
              :required="v.auth === 'kerberos'"
            >
              <AppInput
                :id="id"
                v-model="v.realm"
                :invalid="invalid"
                mono
                placeholder="EXAMPLE.ORG"
              />
            </FormField>
            <FormField
              v-slot="{ id, invalid }"
              label="KDC"
              :error="form.field('kdc')"
              hint="A domain controller as host or host:port. Defaults to the realm's name."
            >
              <AppInput :id="id" v-model="v.kdc" :invalid="invalid" mono />
            </FormField>
          </template>
          <div v-if="v.auth !== 'service_account'" class="flex items-center gap-2">
            <input
              id="tls-accept-self-signed"
              v-model="v.tls_accept_self_signed"
              type="checkbox"
              class="accent-[var(--primary)]"
            />
            <label for="tls-accept-self-signed"
              >Accept a self-signed certificate on the HTTPS listener</label
            >
          </div>
        </template>

        <template v-if="kind === 'ssh_key'">
          <FormField
            v-slot="{ id, invalid }"
            label="User name"
            :error="form.field('username')"
            required
          >
            <AppInput :id="id" v-model="v.username" :invalid="invalid" autocomplete="off" />
          </FormField>
          <FormField
            v-slot="{ id, invalid }"
            label="Private key"
            :error="form.field('private_key')"
            hint="OpenSSH format."
            required
          >
            <textarea
              :id="id"
              v-model="v.private_key"
              rows="5"
              spellcheck="false"
              autocomplete="off"
              class="border-input bg-background w-full rounded-md border px-2.5 py-1.5 font-mono text-[0.85rem]"
              :aria-invalid="invalid"
            />
          </FormField>
          <FormField v-slot="{ id }" label="Passphrase" hint="Only if the key has one.">
            <AppInput :id="id" v-model="v.passphrase" type="password" autocomplete="new-password" />
          </FormField>
        </template>

        <template v-if="kind === 'tls_client'">
          <FormField
            v-slot="{ id, invalid }"
            label="Client certificate"
            :error="form.field('certificate')"
            hint="PEM: the certificate the Docker daemon trusts, then any intermediate certificates."
            required
          >
            <textarea
              :id="id"
              v-model="v.certificate"
              rows="4"
              spellcheck="false"
              autocomplete="off"
              class="border-input bg-background w-full rounded-md border px-2.5 py-1.5 font-mono text-[0.85rem]"
              :aria-invalid="invalid"
              data-testid="tls-certificate"
            />
          </FormField>
          <FormField
            v-slot="{ id, invalid }"
            label="Private key"
            :error="form.field('private_key')"
            hint="PEM, without a passphrase."
            required
          >
            <textarea
              :id="id"
              v-model="v.private_key"
              rows="4"
              spellcheck="false"
              autocomplete="off"
              class="border-input bg-background w-full rounded-md border px-2.5 py-1.5 font-mono text-[0.85rem]"
              :aria-invalid="invalid"
              data-testid="tls-private-key"
            />
          </FormField>
          <FormField
            v-slot="{ id, invalid }"
            label="Certificate authority"
            :error="form.field('ca_certificate')"
            hint="PEM: the authority that issued the daemon's certificate. Leave empty to use the system's trust store."
          >
            <textarea
              :id="id"
              v-model="v.ca_certificate"
              rows="4"
              spellcheck="false"
              autocomplete="off"
              class="border-input bg-background w-full rounded-md border px-2.5 py-1.5 font-mono text-[0.85rem]"
              :aria-invalid="invalid"
              data-testid="tls-ca"
            />
          </FormField>
        </template>

        <template v-if="kind === 'kubernetes'">
          <FormField
            v-slot="{ id, invalid }"
            label="Service account token"
            :error="form.field('token')"
            hint="The bearer token of a service account that may only read, as kubectl create token prints it."
            required
          >
            <AppInput
              :id="id"
              v-model="v.token"
              type="password"
              autocomplete="off"
              mono
              :invalid="invalid"
              data-testid="k8s-token"
            />
          </FormField>
          <FormField
            v-slot="{ id, invalid }"
            label="Cluster certificate authority"
            :error="form.field('ca_certificate')"
            hint="PEM: the authority that issued the API server's certificate (certificate-authority-data of a kubeconfig, decoded). Leave empty to use the system's trust store."
          >
            <textarea
              :id="id"
              v-model="v.ca_certificate"
              rows="4"
              spellcheck="false"
              autocomplete="off"
              class="border-input bg-background w-full rounded-md border px-2.5 py-1.5 font-mono text-[0.85rem]"
              :aria-invalid="invalid"
              data-testid="k8s-ca"
            />
          </FormField>
        </template>

        <FormField
          v-if="kind === 'secret'"
          v-slot="{ id, invalid }"
          :label="SECRET_LABEL"
          :error="form.field('value')"
          hint="A webhook URL, a Discord or Slack webhook URL, a Teams workflow URL, a Telegram bot token, a bearer token, or a login written as user:password (Redfish, HTTP basic, LDAP bind name and password)."
          required
        >
          <AppInput
            :id="id"
            v-model="v.value"
            type="password"
            autocomplete="off"
            mono
            :invalid="invalid"
          />
        </FormField>
      </template>
      <FormField
        v-if="kind !== 'smtp' && kind !== 'secret'"
        v-slot="{ id, invalid }"
        label="Allowed address ranges"
        :error="form.field('allowed_ranges')"
        hint="CIDR ranges, one per line. Probeward uses the credential only on devices inside them, and users who are not administrators may put it on new devices only there. Empty means no limit, and only administrators put it on new devices."
      >
        <textarea
          :id="id"
          v-model="ranges"
          rows="2"
          spellcheck="false"
          placeholder="192.0.2.0/24"
          class="border-input bg-background w-full rounded-md border px-2.5 py-1.5 font-mono text-[0.85rem]"
          :aria-invalid="invalid"
          data-testid="allowed-ranges"
        />
      </FormField>
      <div v-if="isSsh" class="flex flex-col gap-1" data-testid="warden-release">
        <div class="flex items-center gap-2">
          <input
            id="warden-release"
            v-model="wardenRelease"
            type="checkbox"
            class="accent-[var(--primary)]"
          />
          <label for="warden-release">May be released to a Warden</label>
        </div>
        <p class="text-muted-foreground text-[0.92rem]">
          A Warden may be handed this login, sealed to a one-time key, for the hosts of one
          maintenance session and only until it ends. Leave it off to keep the credential away from
          every Warden.
        </p>
      </div>
    </form>
    <template #footer>
      <AppButton @click="open = false">Cancel</AppButton>
      <AppButton type="submit" form="credential-form" variant="primary" :loading="form.busy.value">
        {{ replacing ? 'Save' : 'Add credential' }}
      </AppButton>
    </template>
  </AppDialog>
</template>
