<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { Plus, Trash2 } from '@lucide/vue'
import { api } from '@/api/client'
import type { StoredPlaybook } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import {
  ACTION_KINDS,
  PLAYBOOK_LIMITS,
  blankPlaybookForm,
  formFromPlaybook,
  playbookFromForm,
  rolesOf,
  type ActionForm,
  type PlaybookForm,
} from '@/lib/warden'
import { useSubmit } from '@/lib/useSubmit'
import { useToastStore } from '@/stores/toast'
import { useTreeStore } from '@/stores/tree'

// Create a playbook, or edit one. The server checks every rule (names, paths, units, that each
// action names a known role and each host a real device) and its messages are shown beside the
// part of the form they are about.
const props = defineProps<{ existing?: StoredPlaybook }>()
const emit = defineEmits<{ close: []; saved: [playbook: StoredPlaybook] }>()

const open = ref(true)
watch(open, (v) => !v && emit('close'))

const form = useSubmit()
const toast = useToastStore()
const tree = useTreeStore()

const f = reactive<PlaybookForm>(
  props.existing ? formFromPlaybook(props.existing.playbook) : blankPlaybookForm(),
)

const devices = computed(() => {
  const out: { value: string; label: string }[] = []
  for (const n of tree.built?.byKey.values() ?? []) {
    if (n.kind !== 'device') continue
    const parent = n.parentKey ? tree.built?.byKey.get(n.parentKey) : undefined
    out.push({ value: n.id, label: parent ? `${n.name} (${parent.name})` : n.name })
  }
  return out.sort((a, b) => a.label.localeCompare(b.label))
})
const roles = computed(() => rolesOf(f).map((r) => ({ value: r, label: r })))

function addHost() {
  f.hosts.push({ role: '', device: devices.value[0]?.value ?? '' })
}
function addAction() {
  f.actions.push({
    id: '',
    title: '',
    role: 'incident',
    kind: 'restart_unit',
    target: '',
    auto: false,
  })
}
function setKind(a: ActionForm, kind: ActionForm['kind']) {
  a.kind = kind
}

/** Every field message the server sent, in order, for the list at the top. */
const messages = computed(() => form.error.value?.fields ?? [])
const hostError = (i: number) => form.error.value?.fieldMessage(`playbook.hosts[${i}].device`)

async function submit() {
  const playbook = playbookFromForm(f)
  const r = await form.run(() =>
    props.existing
      ? api.put(
          '/api/v1/playbooks/{id}',
          { version: props.existing.version, playbook },
          { path: { id: props.existing.id } },
        )
      : api.post('/api/v1/playbooks', playbook),
  )
  if (r) {
    toast.success(props.existing ? 'Playbook updated.' : `Saved playbook ${r.playbook.name}.`)
    emit('saved', r)
    open.value = false
  }
}
</script>

<template>
  <AppDialog
    v-model:open="open"
    :title="existing ? `Edit ${existing.playbook.name}` : 'Add playbook'"
    width="lg"
  >
    <form
      id="playbook-form"
      class="flex flex-col gap-4"
      autocomplete="off"
      @submit.prevent="submit"
    >
      <p
        v-if="existing"
        class="border-border text-muted-foreground rounded-md border border-dashed p-2"
      >
        Sessions already created keep the playbook they were made with. A change applies to sessions
        created after you save.
      </p>
      <FormError :message="form.summary.value" />
      <ul v-if="messages.length" class="text-destructive flex flex-col gap-0.5" role="alert">
        <li v-for="m in messages" :key="m.field + m.message" data-testid="field-message">
          <span class="font-mono text-[0.85rem]">{{ m.field }}</span>: {{ m.message }}
        </li>
      </ul>

      <FormField
        v-slot="{ id, invalid }"
        label="Name"
        :error="form.field('name')"
        :hint="`1 to ${PLAYBOOK_LIMITS.nameChars} characters.`"
        required
      >
        <AppInput :id="id" v-model="f.name" :invalid="invalid" placeholder="Shop" />
      </FormField>

      <FormField
        v-slot="{ id, invalid }"
        label="What the service consists of"
        :error="form.field('body')"
        hint="Markdown for the harness: how the parts connect, what healthy looks like, where to start, what never to do, whom to escalate to. It is read as the administrator’s own instructions, so keep secrets out of it."
      >
        <textarea
          :id="id"
          v-model="f.body"
          rows="8"
          spellcheck="false"
          class="border-input bg-background w-full rounded-md border px-2.5 py-1.5 font-mono text-[0.85rem]"
          :aria-invalid="invalid"
        />
      </FormField>

      <fieldset class="flex flex-col gap-2">
        <legend class="text-[0.92rem] font-medium">Hosts</legend>
        <p class="text-muted-foreground text-[0.92rem]">
          The hosts of the service besides the device the incident is on, which always has the role
          <span class="font-mono">incident</span>. At most {{ PLAYBOOK_LIMITS.hosts }}.
        </p>
        <div
          v-for="(h, i) in f.hosts"
          :key="i"
          class="flex flex-wrap items-start gap-2"
          data-testid="host-row"
        >
          <FormField v-slot="{ id }" label="Role" class="w-40">
            <AppInput :id="id" v-model="h.role" mono placeholder="web" />
          </FormField>
          <FormField
            v-slot="{ id, invalid }"
            label="Device"
            :error="hostError(i)"
            class="min-w-64 flex-1"
          >
            <AppSelect
              :id="id"
              v-model="h.device"
              :options="devices"
              :invalid="invalid"
              placeholder="Choose a device"
            />
          </FormField>
          <AppButton
            size="sm"
            variant="ghost"
            class="mt-6"
            :aria-label="`Remove host ${h.role}`"
            @click="f.hosts.splice(i, 1)"
            ><Trash2 class="size-3.5" aria-hidden="true"
          /></AppButton>
        </div>
        <div>
          <AppButton
            size="sm"
            :disabled="f.hosts.length >= PLAYBOOK_LIMITS.hosts"
            data-testid="add-host"
            @click="addHost"
            ><Plus class="size-3.5" aria-hidden="true" /> Add host</AppButton
          >
        </div>
      </fieldset>

      <FormField
        v-slot="{ id, invalid }"
        label="Log paths"
        :error="form.field('log_paths')"
        :hint="`Absolute paths of files or directories the log tail diagnostic may read, one per line, without “..” or spaces. At most ${PLAYBOOK_LIMITS.logPaths}.`"
      >
        <textarea
          :id="id"
          v-model="f.logPaths"
          rows="3"
          spellcheck="false"
          placeholder="/var/log/nginx"
          class="border-input bg-background w-full rounded-md border px-2.5 py-1.5 font-mono text-[0.85rem]"
          :aria-invalid="invalid"
        />
      </FormField>

      <fieldset class="flex flex-col gap-2">
        <legend class="text-[0.92rem] font-medium">Actions</legend>
        <p class="text-muted-foreground text-[0.92rem]">
          What a Warden may change. The harness picks an action by its id and never supplies the
          command. A command runs as written, on the host with the chosen role. “Automatic” applies
          in fix mode only. At most {{ PLAYBOOK_LIMITS.actions }}.
        </p>
        <div
          v-for="(a, i) in f.actions"
          :key="i"
          class="border-border flex flex-col gap-2 rounded-md border p-2"
          data-testid="action-row"
        >
          <div class="flex flex-wrap items-start gap-2">
            <FormField v-slot="{ id }" label="Id" class="w-44">
              <AppInput :id="id" v-model="a.id" mono placeholder="restart-app" />
            </FormField>
            <FormField v-slot="{ id }" label="Title" class="min-w-48 flex-1">
              <AppInput :id="id" v-model="a.title" placeholder="Restart the application" />
            </FormField>
            <FormField v-slot="{ id }" label="Role" class="w-40">
              <AppSelect :id="id" v-model="a.role" :options="roles" />
            </FormField>
          </div>
          <div class="flex flex-wrap items-start gap-2">
            <FormField v-slot="{ id }" label="Kind" class="w-48">
              <AppSelect
                :id="id"
                :model-value="a.kind"
                :options="ACTION_KINDS"
                @update:model-value="(k?: ActionForm['kind']) => k && setKind(a, k)"
              />
            </FormField>
            <FormField
              v-slot="{ id }"
              :label="a.kind === 'command' ? 'Command' : 'Unit'"
              :hint="
                a.kind === 'command'
                  ? `One line, at most ${PLAYBOOK_LIMITS.commandChars} characters.`
                  : 'A systemd unit name, such as nginx.service.'
              "
              class="min-w-64 flex-1"
            >
              <AppInput
                :id="id"
                v-model="a.target"
                mono
                :placeholder="a.kind === 'command' ? '/usr/local/bin/flush-cache' : 'shop.service'"
              />
            </FormField>
            <label class="mt-6 flex items-center gap-1.5">
              <input v-model="a.auto" type="checkbox" class="accent-[var(--primary)]" />
              Automatic
            </label>
            <AppButton
              size="sm"
              variant="ghost"
              class="mt-6"
              :aria-label="`Remove action ${a.id}`"
              @click="f.actions.splice(i, 1)"
              ><Trash2 class="size-3.5" aria-hidden="true"
            /></AppButton>
          </div>
        </div>
        <div>
          <AppButton
            size="sm"
            :disabled="f.actions.length >= PLAYBOOK_LIMITS.actions"
            data-testid="add-action"
            @click="addAction"
            ><Plus class="size-3.5" aria-hidden="true" /> Add action</AppButton
          >
        </div>
      </fieldset>
    </form>
    <template #footer>
      <AppButton @click="open = false">Cancel</AppButton>
      <AppButton type="submit" form="playbook-form" variant="primary" :loading="form.busy.value">
        {{ existing ? 'Save' : 'Add playbook' }}
      </AppButton>
    </template>
  </AppDialog>
</template>
