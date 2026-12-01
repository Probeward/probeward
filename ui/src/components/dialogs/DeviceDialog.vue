<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '@/api/client'
import type { ParentRef, ProbePlatform, WindowsTransport } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import { SETTING_DEFS, type SettingKey } from '@/lib/inherit'
import { useSubmit } from '@/lib/useSubmit'
import { nodeKey } from '@/lib/treeModel'
import { WMI_NOTICE_LINK, WMI_NOTICE_TEXT, WMI_NOTICE_TITLE } from '@/lib/wmiNotice'
import { useCatalogStore } from '@/stores/catalog'
import { useToastStore } from '@/stores/toast'
import { useTreeStore } from '@/stores/tree'

// Creates a device under `parent`, or edits the device `edit`.
const props = defineProps<{ parent?: ParentRef; edit?: { id: string; version: number } }>()
const emit = defineEmits<{ close: [] }>()

const open = ref(true)
watch(open, (v) => !v && emit('close'))

const form = useSubmit()
const toast = useToastStore()
const tree = useTreeStore()
const catalog = useCatalogStore()
const router = useRouter()
const name = ref('')
const address = ref('')
const hostname = ref('')
const transport = ref<WindowsTransport>('winrm')
const loading = ref(false)
// The platform of the probe the device is (or will be) under; native WMI needs a Windows probe.
const platform = ref<ProbePlatform | null>(null)

/** The probe above a node in the loaded tree. */
function probeAbove(key: string): string | null {
  let n = tree.node(key)
  while (n && n.kind !== 'probe') n = n.parentKey ? tree.node(n.parentKey) : undefined
  return n?.id ?? null
}

async function loadPlatform(probeId: string | null) {
  if (!probeId) return
  const probes = await api.get('/api/v1/probes').catch(() => null)
  platform.value = probes?.find((p) => p.id === probeId)?.platform ?? null
}

// Credentials to set on a new device, one per setting; empty means inherit from above. Only the
// settings for which a credential of a fitting kind exists are offered.
const chosen = reactive<Partial<Record<SettingKey, string>>>({})
const credentialFields = computed(() =>
  SETTING_DEFS.filter((d) => d.type === 'credential')
    .map((d) => ({
      def: d,
      options: catalog.credentials.filter((c) => d.credentialKinds?.includes(c.kind)),
    }))
    .filter((f) => f.options.length > 0)
    .map((f) => ({
      key: f.def.key,
      label: f.def.label,
      options: [
        { value: '', label: 'Inherit from above' },
        ...f.options.map((c) => ({ value: c.id, label: c.name })),
      ],
    })),
)
// The credential kinds a discovery job tries (see the discovery page).
const DISCOVERY_KEYS: SettingKey[] = [
  'snmp_credential',
  'ssh_credential',
  'windows_credential',
  'vsphere_credential',
  'tls_client_credential',
  'secret_credential',
]
watch(
  credentialFields,
  (fields) => {
    for (const f of fields) chosen[f.key] ??= ''
  },
  { immediate: true },
)
const chosenSettings = () =>
  Object.fromEntries(Object.entries(chosen).filter(([, v]) => v)) as Record<string, string>

// Shown where WMI is possible, and where a device already uses it so that it can be switched back.
const showTransport = computed(
  () => (platform.value !== null && platform.value !== 'linux') || transport.value === 'wmi',
)
const transportOptions = computed(() => [
  { value: 'winrm' as const, label: 'WinRM (HTTP to the device)' },
  {
    value: 'wmi' as const,
    label:
      platform.value === 'windows'
        ? 'Native WMI (from the Windows probe)'
        : 'Native WMI (needs a Windows probe)',
    disabled: platform.value === 'linux',
  },
])

onMounted(async () => {
  if (!props.edit) {
    const parent = props.parent
    // Credentials are listed for the pickers; without them the dialog still adds the device.
    void catalog.load().catch(() => undefined)
    await loadPlatform(parent ? probeAbove(nodeKey(parent.type, parent.id)) : null)
    return
  }
  loading.value = true
  const d = await form.run(() =>
    api.get('/api/v1/devices/{id}', { path: { id: props.edit?.id ?? '' } }),
  )
  if (d) {
    name.value = d.device.name
    address.value = d.device.address
    hostname.value = d.device.hostname ?? ''
    transport.value = d.device.windows_transport
    await loadPlatform(d.device.probe_id)
  }
  loading.value = false
})

const discovering = ref(false)

async function submit() {
  await save(false)
}

async function addAndDiscover() {
  await save(true)
}

/** Adds (or saves) the device; with `discover`, then starts discovery of its address with the
 * chosen credentials and opens the job. Applying it fills this device, which has the address. */
async function save(discover: boolean) {
  const body = {
    name: name.value.trim(),
    address: address.value.trim(),
    hostname: hostname.value.trim() || null,
    windows_transport: transport.value,
  }
  const r = await form.run(async () => {
    if (props.edit) {
      // The version may have moved since the tree loaded; read it fresh.
      const fresh = await api.get('/api/v1/devices/{id}', { path: { id: props.edit.id } })
      return api.patch(
        '/api/v1/devices/{id}',
        { ...body, version: fresh.device.version },
        { path: { id: props.edit.id } },
      )
    }
    const settings = chosenSettings()
    return api.post('/api/v1/devices', {
      ...body,
      parent: props.parent as ParentRef,
      ...(Object.keys(settings).length > 0 ? { settings } : {}),
    })
  })
  if (r && discover && props.parent) {
    discovering.value = true
    const parent = props.parent
    const job = await form.run(() =>
      api.post('/api/v1/discovery/jobs', {
        probe_id: probeAbove(nodeKey(parent.type, parent.id)),
        target_group_id: parent.type === 'group' ? parent.id : null,
        ranges: [body.address],
        credential_ids: DISCOVERY_KEYS.map((k) => chosen[k]).filter((v): v is string => !!v),
      }),
    )
    discovering.value = false
    // The device exists either way, so the dialog closes: sending it again would add a second one.
    await tree.fetch()
    tree.expand([nodeKey(parent.type, parent.id)])
    open.value = false
    if (job) {
      toast.success(`Created device ${r.name}; discovery started.`)
      await router.push({ name: 'discovery-job', params: { id: job.id } })
    } else {
      toast.error(
        `Created device ${r.name}, but discovery did not start: ${form.error.value?.message ?? 'unknown error'}`,
      )
    }
    return
  }
  if (r) {
    toast.success(props.edit ? 'Device saved.' : `Created device ${r.name}.`)
    await tree.fetch()
    if (props.parent) tree.expand([nodeKey(props.parent.type, props.parent.id)])
    open.value = false
  }
}
</script>

<template>
  <AppDialog
    v-model:open="open"
    :title="edit ? 'Edit device' : 'Add device'"
    description="A device is one host or appliance. Add its sensors next."
    width="sm"
  >
    <form id="device-form" class="flex flex-col gap-3" @submit.prevent="submit">
      <FormError :message="form.summary.value" />
      <FormField v-slot="{ id, invalid }" label="Name" :error="form.field('name')" required>
        <AppInput
          :id="id"
          v-model="name"
          :invalid="invalid"
          placeholder="web-01"
          :disabled="loading"
        />
      </FormField>
      <FormField
        v-slot="{ id, invalid }"
        label="Address"
        :error="form.field('address')"
        hint="The IP address the sensors connect to."
        required
      >
        <AppInput
          :id="id"
          v-model="address"
          :invalid="invalid"
          mono
          placeholder="192.0.2.10"
          :disabled="loading"
        />
      </FormField>
      <FormField
        v-slot="{ id, invalid }"
        label="Host name"
        :error="form.field('hostname')"
        hint="Optional. Used for HTTP and TLS checks."
      >
        <AppInput
          :id="id"
          v-model="hostname"
          :invalid="invalid"
          mono
          placeholder="web-01.example.org"
          :disabled="loading"
        />
      </FormField>
      <FormField
        v-if="showTransport"
        v-slot="{ id, invalid }"
        label="Windows sensors connect by"
        :error="form.field('windows_transport')"
        hint="Native WMI runs on the Windows probe and needs no WinRM on the device."
      >
        <AppSelect
          :id="id"
          v-model="transport"
          :options="transportOptions"
          :invalid="invalid"
          :disabled="loading"
        />
      </FormField>
      <p
        v-if="showTransport && transport === 'wmi'"
        class="border-status-warning/40 bg-status-warning/10 rounded-md border px-3 py-2 text-[0.88rem]"
        data-testid="wmi-notice"
      >
        <strong>{{ WMI_NOTICE_TITLE }}</strong> {{ WMI_NOTICE_TEXT }}
        <a
          :href="WMI_NOTICE_LINK"
          class="text-foreground underline underline-offset-2"
          target="_blank"
          rel="noopener"
          >Read more</a
        >
      </p>
      <fieldset
        v-if="!edit && credentialFields.length > 0"
        class="flex flex-col gap-3"
        data-testid="device-credentials"
      >
        <legend class="font-label mb-1">Credentials</legend>
        <p class="text-muted-foreground -mt-1 text-[0.88rem]">
          Set on this device for its sensors, or left to what the groups above give.
        </p>
        <FormField
          v-for="f in credentialFields"
          :key="f.key"
          v-slot="{ id }"
          :label="f.label"
          :error="form.field(`settings.${f.key}`)"
        >
          <AppSelect
            :id="id"
            v-model="chosen[f.key]"
            :options="f.options"
            :data-testid="`device-cred-${f.key}`"
          />
        </FormField>
      </fieldset>
    </form>
    <template #footer>
      <AppButton @click="open = false">Cancel</AppButton>
      <AppButton
        v-if="!edit && parent"
        :loading="discovering"
        :disabled="form.busy.value || !address.trim()"
        title="Add the device, then discover its sensors with these credentials"
        data-testid="device-discover"
        @click="addAndDiscover"
        >Add and discover</AppButton
      >
      <AppButton
        type="submit"
        form="device-form"
        variant="primary"
        :loading="form.busy.value && !discovering"
      >
        {{ edit ? 'Save' : 'Add device' }}
      </AppButton>
    </template>
  </AppDialog>
</template>
