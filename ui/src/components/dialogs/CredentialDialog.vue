<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { api } from '@/api/client'
import type { Credential, CredentialReference, CredentialValue, WindowsAuth } from '@/api/types'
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
// stored value is never sent back by the API, so the form for a replacement starts empty. A
// credential read from OpenBao is only a reference to a secret there, which holds nothing secret,
// so its form starts filled in.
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
const replaceValue = ref(!props.existing || props.existing.source === 'openbao')
/** Only SSH credentials can go to a Warden, so other kinds send no field at all. */
const wardenRelease = ref(props.existing?.warden_release ?? false)
const isSsh = computed(() => kind.value === 'ssh_password' || kind.value === 'ssh_key')
const releaseField = () => (isSsh.value ? { warden_release: wardenRelease.value } : {})

const SECRET_LABEL = 'Secret value'

const LEVELS: { value: 'no_auth_no_priv' | 'auth_no_priv' | 'auth_priv'; label: string }[] = [
  { value: 'no_auth_no_priv', label: 'No authentication, no privacy' },
  { value: 'auth_no_priv', label: 'Authentication, no privacy' },
  { value: 'auth_priv', label: 'Authentication and privacy' },
]
const AUTH_PROTOCOLS = (['md5', 'sha1', 'sha256', 'sha512'] as const).map((x) => ({
  value: x,
  label: x.toUpperCase(),
}))
const PRIV_PROTOCOLS = (['des', 'aes128', 'aes256'] as const).map((x) => ({
  value: x,
  label: x.toUpperCase(),
}))
const WINDOWS_AUTH: { value: WindowsAuth; label: string }[] = [
  { value: 'negotiate', label: 'Kerberos with a realm, NTLM without' },
  { value: 'kerberos', label: 'Kerberos only' },
  { value: 'ntlm', label: 'NTLM only' },
  { value: 'basic', label: 'Basic (HTTPS only)' },
  { value: 'service_account', label: "The Windows probe's own service account" },
]

type Source = 'vault' | 'openbao'
const SOURCES: { value: Source; label: string }[] = [
  { value: 'vault', label: 'Stored by Probeward (encrypted)' },
  { value: 'openbao', label: 'Read from OpenBao' },
]
const source = ref<Source>(props.existing?.source === 'openbao' ? 'openbao' : 'vault')
const fromStore = computed(() => source.value === 'openbao')

/**
 * A credential field that can be read from the secret. `setting` marks the few that are not
 * secret and may be given as a plain setting instead; `prefill` puts the field's own name in as
 * the key, which suits a secret written for Probeward. An optional key left empty is not read, as
 * a key the secret lacks would fail every poll.
 */
interface StoreField {
  field: string
  label: string
  required?: boolean
  prefill?: boolean
  setting?: boolean
}
const USER: StoreField = { field: 'username', label: 'User name', required: true }
const PASSWORD: StoreField = { field: 'password', label: 'Password', required: true }
const STORE_FIELDS: Record<Kind, StoreField[]> = {
  snmp_v2c: [{ field: 'community', label: 'Community', required: true }],
  snmp_v3: [
    USER,
    { field: 'level', label: 'Security level', setting: true },
    { field: 'auth_protocol', label: 'Authentication protocol', setting: true },
    { field: 'auth_password', label: 'Authentication password', prefill: true },
    { field: 'priv_protocol', label: 'Privacy protocol', setting: true },
    { field: 'priv_password', label: 'Privacy password', prefill: true },
  ],
  ssh_password: [USER, PASSWORD],
  smtp: [USER, PASSWORD],
  login: [USER, PASSWORD],
  vsphere: [USER, PASSWORD],
  ssh_key: [
    USER,
    { field: 'private_key', label: 'Private key', required: true },
    { field: 'passphrase', label: 'Passphrase' },
  ],
  secret: [{ field: 'value', label: SECRET_LABEL, required: true }],
  windows: [
    USER,
    PASSWORD,
    { field: 'domain', label: 'Domain', setting: true },
    { field: 'realm', label: 'Kerberos realm', setting: true },
    { field: 'kdc', label: 'KDC', setting: true },
    { field: 'auth', label: 'Authentication', setting: true },
    { field: 'tls_accept_self_signed', label: 'Accept a self-signed certificate', setting: true },
  ],
  radius: [{ field: 'shared_secret', label: 'Shared secret', required: true }, USER, PASSWORD],
  tls_client: [
    { field: 'certificate', label: 'Client certificate', required: true },
    { field: 'private_key', label: 'Private key', required: true },
    { field: 'ca_certificate', label: 'Certificate authority' },
  ],
  aws: [
    { field: 'access_key_id', label: 'Access key id', required: true },
    { field: 'secret_access_key', label: 'Secret access key', required: true },
    { field: 'session_token', label: 'Session token' },
  ],
  kubernetes: [
    { field: 'token', label: 'Service account token', required: true },
    { field: 'ca_certificate', label: 'Cluster certificate authority' },
  ],
}

const refMount = ref(props.existing?.reference?.mount ?? '')
const refPath = ref(props.existing?.reference?.path ?? '')
/** The key in the secret for each field; empty means the field is not read from the store. */
const keys = reactive<Record<string, string>>({})

function initKeys(k: Kind, from?: CredentialReference | null) {
  for (const f of Object.keys(keys)) delete keys[f]
  for (const f of STORE_FIELDS[k]) {
    keys[f.field] = from ? (from.fields[f.field] ?? '') : f.required || f.prefill ? f.field : ''
  }
}
initKeys(kind.value, props.existing?.reference)

// The settings of an existing reference go into the same inputs as a held value's would.
{
  const s = (props.existing?.reference?.settings ?? {}) as Record<string, unknown>
  const text = (x: unknown) => (typeof x === 'string' ? x : null)
  if (text(s.level)) v.level = text(s.level) as typeof v.level
  if (text(s.auth_protocol)) v.auth_protocol = text(s.auth_protocol) as typeof v.auth_protocol
  if (text(s.priv_protocol)) v.priv_protocol = text(s.priv_protocol) as typeof v.priv_protocol
  if (text(s.auth)) v.auth = text(s.auth) as WindowsAuth
  v.domain = text(s.domain) ?? v.domain
  v.realm = text(s.realm) ?? v.realm
  v.kdc = text(s.kdc) ?? v.kdc
  if (typeof s.tls_accept_self_signed === 'boolean')
    v.tls_accept_self_signed = s.tls_accept_self_signed
}

watch(kind, (k) => initKeys(k))
// The service account needs nothing from a store, so it is not offered there.
watch(fromStore, (s) => {
  if (s && v.auth === 'service_account') v.auth = 'negotiate'
})

const keyed = (f: string) => Boolean(keys[f]?.trim())
/** The SNMPv3 level when it is a setting; `null` when it is read from the store and unknown here. */
const levelSetting = computed(() => (keyed('level') ? null : v.level))
/** Which Windows settings apply to the chosen authentication, as for a held value. */
const winShows = computed(() => {
  const auth = keyed('auth') ? null : v.auth
  return { domain: auth !== 'kerberos', kerberos: auth !== 'ntlm' && auth !== 'basic' }
})

/** Fields of the kind whose key is asked for, leaving out those the chosen level does not use. */
const shownStoreFields = computed(() =>
  STORE_FIELDS[kind.value].filter((f) => {
    if (kind.value !== 'snmp_v3' || levelSetting.value === null) return true
    if (f.field === 'auth_protocol' || f.field === 'auth_password')
      return levelSetting.value !== 'no_auth_no_priv'
    if (f.field === 'priv_protocol' || f.field === 'priv_password')
      return levelSetting.value === 'auth_priv'
    return true
  }),
)
const secretFields = computed(() => shownStoreFields.value.filter((f) => !f.setting))
const settingFields = computed(() => shownStoreFields.value.filter((f) => f.setting))
const settingsKeyedAtStart = settingFields.value.some((f) => keyed(f.field))

const refError = (f: string) => form.field(`reference.${f}`)
const refGeneralError = computed(
  () =>
    refError('fields') ?? refError('kind') ?? refError('store') ?? form.field('reference') ?? null,
)

function buildReference(): CredentialReference {
  const fields: Record<string, string> = {}
  for (const f of shownStoreFields.value) {
    const key = keys[f.field]?.trim()
    if (key) fields[f.field] = key
  }
  const settings: Record<string, string | boolean> = {}
  if (kind.value === 'snmp_v3') {
    const level = levelSetting.value
    if (level !== null) settings.level = level
    if (!fields.auth_protocol && level !== 'no_auth_no_priv')
      settings.auth_protocol = v.auth_protocol
    if (!fields.priv_protocol && (level === null || level === 'auth_priv'))
      settings.priv_protocol = v.priv_protocol
  }
  if (kind.value === 'windows') {
    if (!fields.auth) settings.auth = v.auth
    const shown = {
      domain: winShows.value.domain,
      realm: winShows.value.kerberos,
      kdc: winShows.value.kerberos,
    }
    for (const f of ['domain', 'realm', 'kdc'] as const) {
      const val = v[f].trim()
      if (shown[f] && !fields[f] && val) settings[f] = val
    }
    if (!fields.tls_accept_self_signed) settings.tls_accept_self_signed = v.tls_accept_self_signed
  }
  return {
    kind: kind.value,
    store: 'openbao',
    mount: refMount.value.trim(),
    path: refPath.value.trim(),
    fields,
    // The generated type cannot say the values are text or booleans.
    ...(Object.keys(settings).length
      ? { settings: settings as unknown as CredentialReference['settings'] }
      : {}),
  }
}

/** The new value or reference for the request; nothing when an edit keeps what is there. */
function valueFields():
  { credential: CredentialValue | null } | { reference: CredentialReference } {
  if (!replaceValue.value) return { credential: null }
  return fromStore.value ? { reference: buildReference() } : { credential: build() }
}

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
          ...valueFields(),
          allowed_ranges: rangeList(),
          ...releaseField(),
        },
        { path: { id: props.existing.id } },
      )
    }
    return api.post('/api/v1/credentials', {
      name: name.value.trim(),
      ...valueFields(),
      allowed_ranges: rangeList(),
      ...releaseField(),
    })
  })
  if (r) {
    toast.success(
      props.existing
        ? 'Credential updated.'
        : r.source === 'openbao'
          ? `Saved credential ${r.name}. Its value is read from OpenBao.`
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
        <template v-if="fromStore">
          Probeward stores only where to find the value: the mount, the path and the keys in the
          secret. It reads the secret from OpenBao when it polls, and a remote probe with its own
          OpenBao settings reads it itself.
        </template>
        <template v-else>
          Values are stored encrypted and never shown again, not even to administrators. To change
          one, replace it.
        </template>
      </p>
      <FormError :message="form.summary.value" />
      <FormField v-slot="{ id, invalid }" label="Name" :error="form.field('name')" required>
        <AppInput :id="id" v-model="name" :invalid="invalid" placeholder="Read-only SNMP, site A" />
      </FormField>
      <FormField v-if="!existing && kindOptions.length > 1" v-slot="{ id }" label="Kind">
        <AppSelect :id="id" v-model="kind" :options="kindOptions" data-testid="credential-kind" />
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
        <label for="replace-value">{{
          existing.source === 'openbao'
            ? 'Change where the value is read from'
            : 'Replace the stored value'
        }}</label>
      </div>

      <FormField v-if="replaceValue" v-slot="{ id }" label="Where the value is kept">
        <AppSelect :id="id" v-model="source" :options="SOURCES" data-testid="credential-source" />
      </FormField>

      <template v-if="replaceValue && fromStore">
        <FormField
          v-slot="{ id, invalid }"
          label="Mount"
          :error="refError('mount')"
          hint="The KV version 2 secrets engine the secret is in."
          required
        >
          <AppInput
            :id="id"
            v-model="refMount"
            mono
            placeholder="secret"
            :invalid="invalid"
            data-testid="reference-mount"
          />
        </FormField>
        <FormField
          v-slot="{ id, invalid }"
          label="Path"
          :error="refError('path')"
          hint="The secret's path below the mount."
          required
        >
          <AppInput
            :id="id"
            v-model="refPath"
            mono
            placeholder="probeward/linux-hosts"
            :invalid="invalid"
            data-testid="reference-path"
          />
        </FormField>
        <p class="text-muted-foreground text-[0.92rem]">
          The key in the secret that holds each value. An optional key left empty is not read.
        </p>
        <FormError :message="refGeneralError" />
        <FormField
          v-for="f in secretFields"
          :key="f.field"
          v-slot="{ id, invalid }"
          :label="`${f.label}: key in the secret`"
          :error="refError(`fields.${f.field}`)"
          :required="f.required"
        >
          <AppInput
            :id="id"
            v-model="keys[f.field]"
            mono
            autocomplete="off"
            :placeholder="f.field"
            :invalid="invalid"
            :data-testid="`reference-key-${f.field}`"
          />
        </FormField>

        <template v-if="kind === 'snmp_v3'">
          <FormField
            v-if="!keyed('level')"
            v-slot="{ id, invalid }"
            label="Security level"
            :error="refError('settings.level')"
          >
            <AppSelect
              :id="id"
              v-model="v.level"
              :options="LEVELS"
              :invalid="invalid"
              data-testid="reference-setting-level"
            />
          </FormField>
          <FormField
            v-if="levelSetting !== 'no_auth_no_priv' && !keyed('auth_protocol')"
            v-slot="{ id, invalid }"
            label="Authentication protocol"
            :error="refError('settings.auth_protocol')"
          >
            <AppSelect
              :id="id"
              v-model="v.auth_protocol"
              :options="AUTH_PROTOCOLS"
              :invalid="invalid"
              data-testid="reference-setting-auth_protocol"
            />
          </FormField>
          <FormField
            v-if="
              (levelSetting === null || levelSetting === 'auth_priv') && !keyed('priv_protocol')
            "
            v-slot="{ id, invalid }"
            label="Privacy protocol"
            :error="refError('settings.priv_protocol')"
          >
            <AppSelect
              :id="id"
              v-model="v.priv_protocol"
              :options="PRIV_PROTOCOLS"
              :invalid="invalid"
              data-testid="reference-setting-priv_protocol"
            />
          </FormField>
        </template>

        <template v-if="kind === 'windows'">
          <FormField
            v-if="!keyed('auth')"
            v-slot="{ id, invalid }"
            label="Authentication"
            :error="refError('settings.auth')"
          >
            <AppSelect
              :id="id"
              v-model="v.auth"
              :options="WINDOWS_AUTH.filter((o) => o.value !== 'service_account')"
              :invalid="invalid"
              data-testid="reference-setting-auth"
            />
          </FormField>
          <FormField
            v-if="winShows.domain && !keyed('domain')"
            v-slot="{ id, invalid }"
            label="Domain"
            :error="refError('settings.domain')"
            hint="For NTLM with a domain account. Leave empty for a local account."
          >
            <AppInput
              :id="id"
              v-model="v.domain"
              :invalid="invalid"
              placeholder="EXAMPLE"
              data-testid="reference-setting-domain"
            />
          </FormField>
          <template v-if="winShows.kerberos">
            <FormField
              v-if="!keyed('realm')"
              v-slot="{ id, invalid }"
              label="Kerberos realm"
              :error="refError('settings.realm')"
              hint="The domain's DNS name in capitals. Setting it makes Probeward use Kerberos."
            >
              <AppInput
                :id="id"
                v-model="v.realm"
                :invalid="invalid"
                mono
                placeholder="EXAMPLE.ORG"
                data-testid="reference-setting-realm"
              />
            </FormField>
            <FormField
              v-if="!keyed('kdc')"
              v-slot="{ id, invalid }"
              label="KDC"
              :error="refError('settings.kdc')"
              hint="A domain controller as host or host:port. Defaults to the realm's name."
            >
              <AppInput
                :id="id"
                v-model="v.kdc"
                :invalid="invalid"
                mono
                data-testid="reference-setting-kdc"
              />
            </FormField>
          </template>
          <div v-if="!keyed('tls_accept_self_signed')" class="flex items-center gap-2">
            <input
              id="reference-tls-accept-self-signed"
              v-model="v.tls_accept_self_signed"
              type="checkbox"
              class="accent-[var(--primary)]"
              data-testid="reference-setting-tls_accept_self_signed"
            />
            <label for="reference-tls-accept-self-signed"
              >Accept a self-signed certificate on the HTTPS listener</label
            >
          </div>
        </template>

        <details
          v-if="settingFields.length"
          :open="settingsKeyedAtStart"
          class="flex flex-col gap-2"
          data-testid="reference-setting-keys"
        >
          <summary class="text-muted-foreground cursor-pointer text-[0.92rem]">
            Read these settings from the secret instead
          </summary>
          <div class="mt-2 flex flex-col gap-3">
            <FormField
              v-for="f in settingFields"
              :key="f.field"
              v-slot="{ id, invalid }"
              :label="`${f.label}: key in the secret`"
              :error="refError(`fields.${f.field}`)"
              hint="Leave empty to use the setting above."
            >
              <AppInput
                :id="id"
                v-model="keys[f.field]"
                mono
                autocomplete="off"
                :placeholder="f.field"
                :invalid="invalid"
                :data-testid="`reference-key-${f.field}`"
              />
            </FormField>
          </div>
        </details>
      </template>

      <template v-if="replaceValue && !fromStore">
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
