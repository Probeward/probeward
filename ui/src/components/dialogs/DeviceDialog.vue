<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { api } from '@/api/client'
import type { ParentRef, ProbePlatform, WindowsTransport } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import { useSubmit } from '@/lib/useSubmit'
import { nodeKey } from '@/lib/treeModel'
import { WMI_NOTICE_LINK, WMI_NOTICE_TEXT, WMI_NOTICE_TITLE } from '@/lib/wmiNotice'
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

async function submit() {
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
    return api.post('/api/v1/devices', { ...body, parent: props.parent as ParentRef })
  })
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
    </form>
    <template #footer>
      <AppButton @click="open = false">Cancel</AppButton>
      <AppButton type="submit" form="device-form" variant="primary" :loading="form.busy.value">
        {{ edit ? 'Save' : 'Add device' }}
      </AppButton>
    </template>
  </AppDialog>
</template>
