<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, ApiError } from '@/api/client'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import AppSwitch from '@/components/ui/AppSwitch.vue'
import FormError from '@/components/ui/FormError.vue'
import {
  ACTION_LABEL,
  historyLossLine,
  kindLabel,
  readChosen,
  showValue,
  summaryLine,
  type FileSet,
  type Plan,
  type PlanItem,
  type Problem,
} from '@/lib/configFiles'
import { useConfirmStore } from '@/stores/confirm'
import { useToastStore } from '@/stores/toast'
import { useTreeStore } from '@/stores/tree'

// Import is plan, then apply. Choosing files only reads them in the browser; the server shows
// what they would do before anything changes, and applies exactly that plan or nothing.
const props = defineProps<{
  /** Where the files go: a site or group. Absent for the whole tree. */
  under?: { id: string; name: string }
}>()
const emit = defineEmits<{ close: [] }>()

const open = ref(true)
watch(open, (v) => !v && emit('close'))

const tree = useTreeStore()
const toast = useToastStore()
const confirm = useConfirmStore()

const files = ref<FileSet>({})
const skipped = ref<string[]>([])
const prune = ref(false)
// Copying under a node is the usual reason to import into one.
const clone = ref(props.under !== undefined)
const plan = ref<Plan | null>(null)
const problems = ref<Problem[]>([])
const error = ref<string | null>(null)
const busy = ref(false)
const understood = ref(false)

const fileCount = computed(() => Object.keys(files.value).length)
const removals = computed(() => plan.value?.items.filter((i) => i.action === 'removed') ?? [])
const lossLine = computed(() => (plan.value ? historyLossLine(plan.value) : null))
const needsAck = computed(() => (plan.value?.history_loss.sensors ?? 0) > 0)
const canApply = computed(
  () =>
    plan.value !== null &&
    plan.value.applicable &&
    plan.value.items.length > 0 &&
    (!needsAck.value || understood.value),
)

async function choose(ev: Event) {
  const input = ev.target as HTMLInputElement
  if (!input.files) return
  const read = await readChosen(input.files)
  files.value = { ...files.value, ...read.files }
  skipped.value = read.skipped
  plan.value = null
  problems.value = []
  input.value = ''
}

function body() {
  return {
    files: files.value,
    prune: prune.value,
    clone: clone.value,
    under: props.under ? { id: props.under.id } : undefined,
  }
}

function fail(e: unknown) {
  error.value = e instanceof ApiError ? e.message : 'The request failed.'
}

async function showPlan() {
  busy.value = true
  error.value = null
  understood.value = false
  try {
    const r = await api.post('/api/v1/config/import/plan', body())
    problems.value = r.problems as unknown as Problem[]
    plan.value = (r.plan as unknown as Plan | null) ?? null
  } catch (e) {
    plan.value = null
    problems.value = []
    fail(e)
  } finally {
    busy.value = false
  }
}

async function apply() {
  if (!plan.value) return
  const ok = await confirm.ask({
    title: 'Apply this plan?',
    message: `${summaryLine(plan.value)}. Everything is applied, or nothing is.`,
    details: lossLine.value ? [lossLine.value] : undefined,
    confirmLabel: 'Apply',
    destructive: removals.value.length > 0,
  })
  if (!ok) return
  busy.value = true
  error.value = null
  try {
    await api.post('/api/v1/config/import/apply', { ...body(), plan_id: plan.value.plan_id })
    toast.success('Imported the files.')
    await tree.fetch()
    open.value = false
  } catch (e) {
    if (e instanceof ApiError && e.code === 'plan_stale') {
      // Somebody changed the tree, or the files, since the plan was shown: show the new plan.
      await showPlan()
      error.value =
        'The configuration changed after this plan was made, so nothing was applied. Check the new plan below.'
    } else {
      fail(e)
    }
  } finally {
    busy.value = false
  }
}

const GLYPH: Record<PlanItem['action'], string> = {
  created: '+',
  changed: '~',
  moved: '>',
  renamed: 'r',
  removed: '-',
}

function where(i: PlanItem): string {
  return i.path.join(' / ')
}
</script>

<template>
  <AppDialog
    v-model:open="open"
    :title="under ? `Import files under ${under.name}` : 'Import files'"
    description="Choose the files, then check the plan. Nothing changes until you apply it."
    width="lg"
  >
    <div class="flex flex-col gap-3">
      <FormError :message="error" />
      <div class="flex flex-wrap items-center gap-2">
        <label
          class="border-input bg-secondary text-secondary-foreground hover:bg-accent inline-flex h-7.5 cursor-pointer items-center rounded-md border px-3 font-medium"
        >
          Choose files
          <input
            type="file"
            multiple
            accept=".yaml,.yml"
            class="sr-only"
            data-testid="import-files"
            @change="choose"
          />
        </label>
        <label
          class="border-input bg-secondary text-secondary-foreground hover:bg-accent inline-flex h-7.5 cursor-pointer items-center rounded-md border px-3 font-medium"
        >
          Choose a folder
          <input
            type="file"
            webkitdirectory
            class="sr-only"
            data-testid="import-folder"
            @change="choose"
          />
        </label>
        <span class="text-muted-foreground" data-testid="import-count">
          {{ fileCount === 0 ? 'No files chosen' : `${fileCount} file(s) chosen` }}
        </span>
      </div>
      <ul v-if="skipped.length" class="text-muted-foreground list-disc pl-5">
        <li v-for="s in skipped" :key="s">{{ s }}</li>
      </ul>

      <div class="flex flex-col gap-2">
        <label class="flex items-center gap-2">
          <AppSwitch v-model="prune" aria-label="Remove what the files do not mention" />
          <span>
            Remove what the files do not mention
            <span class="text-muted-foreground block">
              Only below what is imported. The history of removed sensors goes with them.
            </span>
          </span>
        </label>
        <label class="flex items-center gap-2">
          <AppSwitch v-model="clone" aria-label="Copy as new objects" />
          <span>
            Copy as new objects
            <span class="text-muted-foreground block">
              Ignores the ids in the files, so nothing existing is changed.
            </span>
          </span>
        </label>
      </div>

      <div>
        <AppButton
          variant="primary"
          :disabled="fileCount === 0"
          :loading="busy && !plan"
          data-testid="import-plan"
          @click="showPlan"
        >
          Show plan
        </AppButton>
      </div>

      <section
        v-if="problems.length"
        class="border-destructive/50 rounded-md border p-3"
        role="alert"
        data-testid="import-problems"
      >
        <h3 class="text-destructive mb-1 font-semibold">
          The files have {{ problems.length }} problem{{ problems.length === 1 ? '' : 's' }}
        </h3>
        <ul class="flex flex-col gap-1">
          <li v-for="(p, i) in problems" :key="i" class="font-mono text-[0.9rem]">
            {{ p.file }}<template v-if="p.line">:{{ p.line }}:{{ p.column }}</template>
            <template v-if="p.path"> {{ p.path }}</template>: {{ p.message }}
          </li>
        </ul>
      </section>

      <section v-if="plan" class="flex flex-col gap-2" data-testid="import-plan-view">
        <h3 class="font-semibold" data-testid="import-summary">{{ summaryLine(plan) }}</h3>
        <p v-if="plan.options.prune" class="text-muted-foreground">
          Prune is on: what the files do not mention below the imported root is removed.
        </p>
        <div
          v-for="b in plan.blocked"
          :key="b.message"
          class="border-destructive/50 text-destructive rounded-md border p-2"
          role="alert"
        >
          Cannot apply: {{ b.message }}
        </div>
        <div v-if="plan.requirements.length" data-testid="import-credentials">
          <h4 class="font-medium">Credentials the files name</h4>
          <ul class="list-disc pl-5">
            <li v-for="r in plan.requirements" :key="r.name">
              <span class="font-medium">{{ r.name }}</span>
              <span v-if="r.kind" class="text-muted-foreground"> ({{ r.kind }})</span>, not found
              here<template v-if="r.used_by_total">; used {{ r.used_by_total }} time(s)</template>
            </li>
          </ul>
        </div>
        <ul class="divide-border border-border max-h-80 divide-y overflow-y-auto rounded-md border">
          <li
            v-for="(i, n) in plan.items"
            :key="n"
            class="px-3 py-1.5"
            :data-testid="`plan-item-${i.action}`"
          >
            <div class="flex items-baseline gap-2">
              <span class="w-4 font-mono" :title="ACTION_LABEL[i.action]">{{
                GLYPH[i.action]
              }}</span>
              <span class="text-muted-foreground w-28 shrink-0">{{ kindLabel(i.kind) }}</span>
              <span class="min-w-0 break-words">{{ where(i) }}</span>
            </div>
            <div v-if="i.moved_from" class="text-muted-foreground pl-6">
              moved from {{ i.moved_from.join(' / ') }}
            </div>
            <div v-if="i.renamed_from" class="text-muted-foreground pl-6">
              renamed from "{{ i.renamed_from }}"
            </div>
            <ul v-if="i.changes.length" class="pl-6 font-mono text-[0.9rem]">
              <li v-for="c in i.changes" :key="c.field">
                {{ c.field }}: {{ showValue(c.old) }} → {{ showValue(c.new) }}
              </li>
            </ul>
          </li>
          <li v-if="plan.items.length === 0" class="text-muted-foreground px-3 py-2">
            Nothing to change.
          </li>
        </ul>
        <p
          v-for="(n, k) in plan.left_alone"
          :key="k"
          class="text-muted-foreground"
          data-testid="import-left-alone"
        >
          {{ n }} {{ kindLabel(String(k)) }}(s) are not in the files and are left as they are.
        </p>
        <div
          v-if="removals.length && lossLine"
          class="border-destructive/50 rounded-md border p-2"
          role="alert"
          data-testid="import-history-loss"
        >
          <p class="text-destructive font-medium">{{ lossLine }}</p>
          <label class="mt-1 flex items-center gap-2">
            <input v-model="understood" type="checkbox" data-testid="import-understood" />
            I understand this cannot be undone
          </label>
        </div>
      </section>
    </div>
    <template #footer>
      <AppButton @click="open = false">Cancel</AppButton>
      <AppButton
        variant="primary"
        :disabled="!canApply"
        :loading="busy && plan !== null"
        data-testid="import-apply"
        @click="apply"
      >
        Apply
      </AppButton>
    </template>
  </AppDialog>
</template>
