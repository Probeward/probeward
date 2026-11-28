<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { api, ApiError } from '@/api/client'
import type { PushTokenIssued, PushTokenStatus } from '@/api/types'
import PushUrlPanel from '@/components/forms/PushUrlPanel.vue'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import { ageOf, formatDateTime } from '@/lib/format'
import { useNow } from '@/lib/useNow'
import { useConfirmStore } from '@/stores/confirm'
import { useToastStore } from '@/stores/toast'

const props = defineProps<{ sensorId: string; canEdit: boolean; pollStamp?: string | null }>()

const confirm = useConfirmStore()
const toast = useToastStore()
const now = useNow()

const status = ref<PushTokenStatus | null>(null)
const error = ref('')
const busy = ref(false)
const issued = ref<PushTokenIssued | null>(null)
const open = computed({
  get: () => issued.value !== null,
  set: (v) => {
    if (!v) issued.value = null
  },
})

async function load() {
  try {
    status.value = await api.get('/api/v1/sensors/{id}/push-token', {
      path: { id: props.sensorId },
    })
    error.value = ''
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : 'Could not load the push URL.'
  }
}
onMounted(load)
watch(() => [props.sensorId, props.pollStamp], load)

async function issue() {
  const rotating = status.value?.issued === true
  if (rotating) {
    const ok = await confirm.ask({
      title: 'Rotate the push token?',
      message:
        'The current URL stops working at once. Every job that reports to it must be given the new one.',
      confirmLabel: 'Rotate token',
      destructive: true,
    })
    if (!ok) return
  }
  busy.value = true
  try {
    issued.value = await api.post('/api/v1/sensors/{id}/push-token', undefined, {
      path: { id: props.sensorId },
    })
    await load()
  } catch (e) {
    toast.fail(e)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <section class="bg-card border-border rounded-lg border p-4" data-testid="push-card">
    <h2 class="font-label mb-1.5">Push URL</h2>
    <p class="text-muted-foreground max-w-prose">
      This sensor is never polled. A job, script or agent reports to its push URL, and the report is
      the sensor's result. Set the sensor's interval to how often it should report.
    </p>
    <p v-if="error" class="text-destructive mt-2" role="alert">{{ error }}</p>
    <template v-else-if="status">
      <dl class="mt-3 grid max-w-xl grid-cols-[10rem_1fr] gap-y-1">
        <dt class="text-muted-foreground">URL</dt>
        <dd class="font-mono text-[0.88rem] break-all" data-testid="push-url-template">
          {{ status.issued ? status.url_template : 'not created yet' }}
        </dd>
        <template v-if="status.issued">
          <dt class="text-muted-foreground">Token created</dt>
          <dd>{{ formatDateTime(status.rotated_at ?? status.created_at) }}</dd>
          <dt class="text-muted-foreground">Last report</dt>
          <dd data-testid="push-last">
            <template v-if="status.last_push_at"
              >{{ ageOf(status.last_push_at, now) }} ago<template v-if="status.last_push_ip">
                from <span class="font-mono">{{ status.last_push_ip }}</span></template
              ></template
            ><template v-else>none yet</template>
          </dd>
        </template>
      </dl>
      <div v-if="canEdit" class="mt-3">
        <AppButton :loading="busy" data-testid="push-issue" @click="issue">{{
          status.issued ? 'Rotate token' : 'Create push URL'
        }}</AppButton>
      </div>
    </template>
    <AppDialog
      v-model:open="open"
      :title="issued?.rotated ? 'New push URL' : 'Push URL'"
      width="lg"
    >
      <PushUrlPanel v-if="issued" :url="issued.url" :rotated="issued.rotated" />
      <template #footer>
        <AppButton variant="primary" @click="open = false">Done</AppButton>
      </template>
    </AppDialog>
  </section>
</template>
