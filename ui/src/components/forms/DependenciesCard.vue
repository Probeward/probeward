<script setup lang="ts">
import { computed, ref } from 'vue'
import { RouterLink } from 'vue-router'
import { Trash2 } from '@lucide/vue'
import { api, ApiError } from '@/api/client'
import type { Device, EffectiveDependency, NodeRef } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import FormError from '@/components/ui/FormError.vue'
import { nodeKey } from '@/lib/treeModel'
import { useConfirmStore } from '@/stores/confirm'
import { useToastStore } from '@/stores/toast'
import { useTreeStore } from '@/stores/tree'

/**
 * Dependencies of a device or a sensor. A check that depends on another is suppressed, not
 * paged, while that other check is down. Groups never imply a dependency.
 */
const props = defineProps<{
  dependent: NodeRef
  dependencies: EffectiveDependency[]
  /** For a device: lets the user choose its master check. */
  device?: Device
  /** Sensors on this device cannot be picked as an explicit dependency of the device. */
  deviceId: string
  deviceSensors?: { id: string; name: string }[]
}>()
const emit = defineEmits<{ changed: [] }>()

const tree = useTreeStore()
const toast = useToastStore()
const confirm = useConfirmStore()
const canEdit = computed(() => tree.may(props.dependent.type, props.dependent.id, 'configure'))

const error = ref<ApiError | null>(null)
const search = ref('')
const adding = ref(false)

const KIND_LABEL: Record<string, string> = {
  master_check: 'Master check of the device',
  device: 'Set on the device',
  sensor: 'Set on this sensor',
}

// Sensors that could be depended on: anywhere in the tree except this node's own device.
const candidates = computed(() => {
  const q = search.value.trim().toLowerCase()
  const out: { id: string; label: string }[] = []
  for (const n of tree.built?.byKey.values() ?? []) {
    if (n.kind !== 'sensor' || n.parentKey === nodeKey('device', props.deviceId)) continue
    const dev = n.parentKey ? tree.built?.byKey.get(n.parentKey) : undefined
    const label = `${dev?.name ?? '?'} / ${n.name}`
    if (q && !label.toLowerCase().includes(q)) continue
    out.push({ id: n.id, label })
    if (out.length >= 8) break
  }
  return out
})

function nameOfSensor(id: string): string {
  return tree.built?.byKey.get(nodeKey('sensor', id))?.name ?? id
}

function describeError(e: unknown) {
  error.value = e instanceof ApiError ? e : null
  if (!(e instanceof ApiError)) toast.fail(e)
}

const cycleText = computed(() => {
  const c = error.value?.detail?.cycle
  if (!c?.length) return null
  return c
    .map((id) => {
      const n = tree.built?.byKey.get(nodeKey('sensor', id))
      const dev = n?.parentKey ? tree.built?.byKey.get(n.parentKey) : undefined
      return n ? `${dev?.name ?? ''} / ${n.name}` : id
    })
    .join('  ->  ')
})

async function add(healthCheck: string) {
  error.value = null
  try {
    await api.post('/api/v1/dependencies', {
      dependent: props.dependent,
      health_check: healthCheck,
    })
    toast.success('Dependency added.')
    adding.value = false
    search.value = ''
    emit('changed')
  } catch (e) {
    describeError(e)
  }
}

async function remove(d: EffectiveDependency) {
  if (!d.id) return
  const ok = await confirm.ask({
    title: 'Remove this dependency?',
    message: `The checks will no longer be suppressed when ${d.health_check_name} is down.`,
    confirmLabel: 'Remove',
    destructive: true,
  })
  if (!ok) return
  try {
    await api.delete('/api/v1/dependencies/{id}', { path: { id: d.id } })
    toast.success('Dependency removed.')
    emit('changed')
  } catch (e) {
    describeError(e)
  }
}

async function setMaster(sensorId: string) {
  if (!props.device) return
  error.value = null
  try {
    await api.put(
      '/api/v1/devices/{id}/master-check',
      { sensor_id: sensorId || null, version: props.device.version },
      { path: { id: props.device.id } },
    )
    toast.success('Master check changed.')
    emit('changed')
  } catch (e) {
    describeError(e)
  }
}
</script>

<template>
  <section class="bg-card border-border rounded-lg border" data-testid="dependencies">
    <header class="border-border flex items-center justify-between border-b px-4 py-2.5">
      <h2 class="font-label">Dependencies</h2>
      <AppButton v-if="canEdit && !adding" size="sm" @click="adding = true"
        >Add dependency</AppButton
      >
    </header>
    <div class="flex flex-col gap-3 p-4">
      <p class="text-muted-foreground">
        When a check below is down, the checks that depend on it are suppressed, so one failure
        gives one page. Group membership never suppresses anything.
      </p>
      <div v-if="error" class="flex flex-col gap-1">
        <FormError :message="error.message" />
        <p v-if="cycleText" class="text-destructive font-mono text-[0.88rem]" data-testid="cycle">
          Cycle: {{ cycleText }}
        </p>
      </div>

      <div v-if="device && canEdit && deviceSensors?.length" class="flex items-center gap-3">
        <label for="master-check" class="w-40 shrink-0 font-medium">Master check</label>
        <AppSelect
          id="master-check"
          class="max-w-72"
          :model-value="device.master_sensor_id ?? ''"
          :options="[
            { value: '', label: 'Automatic (the ping sensor)' },
            ...deviceSensors.map((s) => ({ value: s.id, label: s.name })),
          ]"
          @update:model-value="setMaster(String($event))"
        />
      </div>

      <ul v-if="dependencies.length" class="divide-border divide-y">
        <li
          v-for="d in dependencies"
          :key="d.id ?? d.health_check"
          class="flex items-center gap-3 py-1.5"
        >
          <RouterLink
            v-if="d.health_check_visible"
            :to="{ name: 'sensor', params: { id: d.health_check } }"
            class="font-medium hover:underline"
          >
            {{ d.health_check_name || nameOfSensor(d.health_check) }}
          </RouterLink>
          <span
            v-else
            class="text-muted-foreground font-medium"
            data-testid="hidden-health-check"
            >{{ d.health_check_name }}</span
          >
          <span class="text-muted-foreground flex-1 text-[0.88rem]">{{
            KIND_LABEL[d.kind] ?? d.kind
          }}</span>
          <AppButton
            v-if="canEdit && d.id"
            size="sm"
            variant="ghost"
            :aria-label="`Remove dependency on ${d.health_check_name}`"
            @click="remove(d)"
          >
            <Trash2 class="size-3.5" aria-hidden="true" />
          </AppButton>
        </li>
      </ul>
      <p v-else class="text-muted-foreground">No dependencies.</p>

      <div v-if="adding" class="border-border flex flex-col gap-2 rounded-md border p-3">
        <label for="dep-search" class="font-medium">Depends on which check?</label>
        <AppInput id="dep-search" v-model="search" placeholder="Search by device or sensor name" />
        <ul class="flex flex-col">
          <li v-for="c in candidates" :key="c.id">
            <button class="hover:bg-accent w-full rounded px-2 py-1 text-left" @click="add(c.id)">
              {{ c.label }}
            </button>
          </li>
          <li v-if="candidates.length === 0" class="text-muted-foreground px-2 py-1">
            No matching sensors.
          </li>
        </ul>
        <div><AppButton size="sm" variant="ghost" @click="adding = false">Cancel</AppButton></div>
      </div>
    </div>
  </section>
</template>
