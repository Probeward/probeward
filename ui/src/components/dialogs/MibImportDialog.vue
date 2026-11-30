<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { ChevronDown, ChevronRight, CircleAlert, CircleCheck, Search, X } from '@lucide/vue'
import { api, ApiError } from '@/api/client'
import type { MibCatalogue, MibDraft, MibFile, MibSelection, MibTable } from '@/api/types'
import AppButton from '@/components/ui/AppButton.vue'
import AppDialog from '@/components/ui/AppDialog.vue'
import AppInput from '@/components/ui/AppInput.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import FormError from '@/components/ui/FormError.vue'
import FormField from '@/components/ui/FormField.vue'
import {
  PAGE_SIZE,
  buildSelections,
  choiceProblem,
  describeSelection,
  emptyChoice,
  filterScalars,
  filterTables,
  formatBytes,
  formatUnit,
  isCounter,
  objectKey,
  page,
  sizeProblem,
  textColumns,
  utf8Size,
  type TableChoice,
} from '@/lib/mibImport'
import { nodeKey } from '@/lib/treeModel'
import { useSubmit } from '@/lib/useSubmit'
import { useCatalogStore } from '@/stores/catalog'
import { useToastStore } from '@/stores/toast'
import { useTreeStore } from '@/stores/tree'

const props = defineProps<{ deviceId: string; deviceName: string }>()
const emit = defineEmits<{ close: [] }>()

const open = ref(true)
watch(open, (v) => !v && emit('close'))

const catalog = useCatalogStore()
const toast = useToastStore()
const tree = useTreeStore()
const reading = useSubmit()
const drafting = useSubmit()

type Step = 'choose' | 'pick' | 'review'
const step = ref<Step>('choose')

// Choose --------------------------------------------------------------------------------------

interface PickedFile {
  name: string
  text: string
  size: number
}
const files = ref<PickedFile[]>([])
const pasted = ref('')
const builtin = ref<string[]>([])
const fileProblem = ref<string | null>(null)
const fileInput = ref<HTMLInputElement | null>(null)

const pastedSize = computed(() => (pasted.value ? utf8Size(pasted.value) : 0))
const totalSize = computed(() => files.value.reduce((n, f) => n + f.size, 0) + pastedSize.value)
const tooLarge = computed(() => sizeProblem([...files.value.map((f) => f.size), pastedSize.value]))

async function onFiles(ev: Event) {
  const input = ev.target as HTMLInputElement
  const chosen = Array.from(input.files ?? [])
  input.value = ''
  fileProblem.value = null
  for (const f of chosen) {
    try {
      const text = await f.text()
      const next: PickedFile = { name: f.name, text, size: utf8Size(text) }
      files.value = [...files.value.filter((x) => x.name !== f.name), next]
    } catch {
      fileProblem.value = `${f.name} could not be read.`
    }
  }
}

function dropFile(name: string) {
  files.value = files.value.filter((f) => f.name !== name)
}

/** The texts as the server takes them. The paste box is one more file. */
function mibFiles(): MibFile[] {
  const out: MibFile[] = files.value.map((f) => ({ name: f.name, text: f.text }))
  if (pasted.value.trim()) out.push({ name: 'pasted text', text: pasted.value })
  return out
}

const canRead = computed(
  () => !tooLarge.value && (mibFiles().length > 0 || builtin.value.length > 0),
)

// Pick ----------------------------------------------------------------------------------------

const cat = ref<MibCatalogue | null>(null)
const query = ref('')
const scalarsShown = ref(PAGE_SIZE)
const tablesShown = ref(PAGE_SIZE)
const scalarSel = reactive(new Set<string>())
const choices = reactive<Record<string, TableChoice>>({})
const openTables = reactive(new Set<string>())

watch(query, () => {
  scalarsShown.value = PAGE_SIZE
  tablesShown.value = PAGE_SIZE
})

// The entry is made when the table is opened, never while rendering, so a template reading it
// does not change state.
function ch(t: MibTable): TableChoice {
  return choices[objectKey(t.module, t.name)]!
}

async function read() {
  if (!canRead.value) return
  const r = await reading.run(() =>
    api.post(
      '/api/v1/devices/{id}/mib/inspect',
      { files: mibFiles(), builtin: builtin.value },
      { path: { id: props.deviceId } },
    ),
  )
  if (!r) return
  cat.value = r
  // Keep what was chosen where the object is still listed.
  const scalarKeys = new Set(r.scalars.map((s) => objectKey(s.module, s.name)))
  for (const k of [...scalarSel]) if (!scalarKeys.has(k)) scalarSel.delete(k)
  const tableKeys = new Set(r.tables.map((t) => objectKey(t.module, t.name)))
  for (const k of Object.keys(choices)) if (!tableKeys.has(k)) delete choices[k]
  for (const k of [...openTables]) if (!tableKeys.has(k)) openTables.delete(k)
  builtin.value = builtin.value.filter((b) => r.builtin_modules.includes(b))
  scalarsShown.value = PAGE_SIZE
  tablesShown.value = PAGE_SIZE
  step.value = 'pick'
}

const readErrors = computed(() => reading.error.value?.fields.map((f) => f.message) ?? [])

const scalarList = computed(() => filterScalars(cat.value?.scalars ?? [], query.value))
const tableList = computed(() => filterTables(cat.value?.tables ?? [], query.value))
const scalarPage = computed(() => page(scalarList.value, scalarsShown.value))
const tablePage = computed(() => page(tableList.value, tablesShown.value))

function toggleScalar(key: string, on: boolean) {
  if (on) scalarSel.add(key)
  else scalarSel.delete(key)
}

function toggleColumn(t: MibTable, column: string, on: boolean) {
  const c = ch(t)
  c.columns = on ? [...c.columns, column] : c.columns.filter((x) => x !== column)
}

function toggleTable(t: MibTable) {
  const key = objectKey(t.module, t.name)
  if (openTables.has(key)) {
    openTables.delete(key)
    return
  }
  choices[key] ??= emptyChoice(t)
  openTables.add(key)
}

const selections = computed<MibSelection[]>(() =>
  cat.value ? buildSelections(cat.value, scalarSel, choices) : [],
)
const tableProblems = computed(() => {
  const out: Record<string, string> = {}
  for (const t of cat.value?.tables ?? []) {
    const k = objectKey(t.module, t.name)
    const p = choices[k] ? choiceProblem(choices[k]) : null
    if (p) out[k] = p
  }
  return out
})
const hasProblems = computed(() => Object.keys(tableProblems.value).length > 0)

function moduleProblems(list: { line: number; message: string }[]): string[] {
  return list.map((p) => (p.line > 0 ? `Line ${p.line}: ${p.message}` : p.message))
}

// Review --------------------------------------------------------------------------------------

interface DraftRow extends MibDraft {
  status: 'ready' | 'adding' | 'created' | 'failed'
  error: string | null
  sensorId: string | null
}
const drafts = ref<DraftRow[]>([])
const draftErrors = ref<{ label: string; message: string }[]>([])
const adding = ref(false)
const attempted = ref(false)

async function review() {
  if (hasProblems.value || selections.value.length === 0) return
  const chosen = selections.value
  const r = await drafting.run(() =>
    api.post(
      '/api/v1/devices/{id}/mib/drafts',
      { files: mibFiles(), builtin: builtin.value, selections: chosen },
      { path: { id: props.deviceId } },
    ),
  )
  if (!r) return
  drafts.value = r.drafts.map((d) => ({ ...d, status: 'ready', error: null, sensorId: null }))
  draftErrors.value = r.errors.map((e) => ({
    label: chosen[e.index] ? describeSelection(chosen[e.index]!) : `Selection ${e.index + 1}`,
    message: e.message,
  }))
  attempted.value = false
  step.value = 'review'
}

function kindName(kind: string): string {
  return catalog.kindByName.get(kind)?.display_name ?? kind
}

const created = computed(() => drafts.value.filter((d) => d.status === 'created').length)
const failed = computed(() => drafts.value.filter((d) => d.status === 'failed').length)
const waiting = computed(() => drafts.value.length - created.value)
const finished = computed(() => attempted.value && !adding.value && failed.value === 0)

function failure(e: unknown): string {
  if (e instanceof ApiError) {
    const fields = e.fields.map((f) => f.message).filter((m) => m !== e.message)
    return [e.message, ...fields].join(' ')
  }
  return 'The sensor could not be created.'
}

async function addAll() {
  if (adding.value) return
  adding.value = true
  attempted.value = true
  for (const d of drafts.value) {
    if (d.status === 'created') continue
    d.status = 'adding'
    d.error = null
    try {
      const s = await api.post('/api/v1/sensors', {
        device_id: props.deviceId,
        kind: d.kind,
        name: d.name.trim(),
        params: d.params,
      })
      d.status = 'created'
      d.sensorId = s.id
    } catch (e) {
      d.status = 'failed'
      d.error = failure(e)
    }
  }
  adding.value = false
  if (created.value > 0) {
    await tree.fetch()
    tree.expand([nodeKey('device', props.deviceId)])
    toast.success(`Created ${created.value} ${created.value === 1 ? 'sensor' : 'sensors'}.`)
  }
}

function backToPick() {
  step.value = 'pick'
  drafting.reset()
}

const title = computed(() => `Import from MIB to ${props.deviceName}`)
const chip = 'bg-muted text-muted-foreground rounded px-1.5 font-mono text-[0.8rem]'
</script>

<template>
  <AppDialog v-model:open="open" :title="title" width="xl">
    <!-- Choose -->
    <div v-if="step === 'choose'" class="flex flex-col gap-4" data-testid="mib-choose">
      <p class="text-muted-foreground">
        Read the MIB files of the device and pick the values to watch. Add the vendor module
        together with every module it imports that is not built in. The files are read here and sent
        only to this server.
      </p>
      <FormError :message="reading.summary.value" />
      <ul v-if="readErrors.length" class="flex flex-col gap-1" data-testid="mib-read-errors">
        <li
          v-for="(m, i) in readErrors"
          :key="i"
          class="border-destructive/40 bg-destructive/10 rounded-md border px-3 py-1.5 break-words"
        >
          {{ m }}
        </li>
      </ul>

      <section class="flex flex-col gap-2">
        <h3 class="font-medium">MIB files</h3>
        <div class="flex flex-wrap items-center gap-2">
          <AppButton @click="fileInput?.click()">Choose files</AppButton>
          <input
            ref="fileInput"
            type="file"
            multiple
            class="sr-only"
            aria-label="MIB files"
            data-testid="mib-file-input"
            @change="onFiles"
          />
          <span v-if="files.length === 0" class="text-muted-foreground">No file chosen.</span>
        </div>
        <p v-if="fileProblem" class="text-destructive" role="alert">{{ fileProblem }}</p>
        <ul v-if="files.length" class="flex flex-col gap-1" data-testid="mib-files">
          <li
            v-for="f in files"
            :key="f.name"
            class="border-border flex items-center justify-between gap-2 rounded-md border px-2 py-1"
          >
            <span class="min-w-0 truncate">{{ f.name }}</span>
            <span class="flex shrink-0 items-center gap-2">
              <span class="text-muted-foreground font-mono text-[0.85rem]">{{
                formatBytes(f.size)
              }}</span>
              <button
                type="button"
                class="text-muted-foreground hover:text-foreground"
                :aria-label="`Remove ${f.name}`"
                @click="dropFile(f.name)"
              >
                <X class="size-4" aria-hidden="true" />
              </button>
            </span>
          </li>
        </ul>
      </section>

      <FormField v-slot="{ id }" label="Or paste MIB text">
        <textarea
          :id="id"
          v-model="pasted"
          rows="6"
          spellcheck="false"
          class="border-input bg-background rounded-md border px-2.5 py-1.5 font-mono text-[0.88rem]"
          data-testid="mib-paste"
        />
      </FormField>

      <p v-if="tooLarge" class="text-destructive" role="alert" data-testid="mib-too-large">
        {{ tooLarge }}
      </p>
      <p v-else-if="totalSize > 0" class="text-muted-foreground">
        {{ formatBytes(totalSize) }} to read.
      </p>

      <section v-if="cat" class="flex flex-col gap-1.5">
        <h3 class="font-medium">Built-in standard modules</h3>
        <div class="flex flex-wrap gap-x-4 gap-y-1">
          <label v-for="b in cat.builtin_modules" :key="b" class="flex items-center gap-1.5">
            <input v-model="builtin" type="checkbox" :value="b" class="accent-[var(--primary)]" />
            <span class="font-mono text-[0.9rem]">{{ b }}</span>
          </label>
        </div>
      </section>
      <p v-else class="text-muted-foreground">
        The standard modules, such as the interface and host resources MIBs, can be listed after the
        first read.
      </p>
    </div>

    <!-- Pick -->
    <div v-else-if="step === 'pick' && cat" class="flex flex-col gap-4" data-testid="mib-pick">
      <FormError :message="drafting.summary.value" />
      <section class="flex flex-col gap-1.5">
        <h3 class="font-medium">Modules read</h3>
        <ul class="flex flex-col gap-1.5" data-testid="mib-modules">
          <li
            v-for="m in cat.modules"
            :key="m.name"
            class="border-border rounded-md border px-3 py-1.5"
          >
            <div class="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
              <span class="font-mono font-medium">{{ m.name }}</span>
              <span v-if="m.builtin" :class="chip">built in</span>
              <span class="text-muted-foreground">
                {{ m.scalars }} {{ m.scalars === 1 ? 'scalar' : 'scalars' }}, {{ m.tables }}
                {{ m.tables === 1 ? 'table' : 'tables' }}
              </span>
            </div>
            <p v-if="m.missing_imports.length" class="text-status-warning mt-1">
              Imports {{ m.missing_imports.join(', ') }}: add the module that defines it; objects
              that depend on it are left out.
            </p>
            <details v-if="m.unresolved.length" class="mt-1">
              <summary class="cursor-pointer">
                {{ m.unresolved.length }} unresolved
                {{ m.unresolved.length === 1 ? 'reference' : 'references' }}
              </summary>
              <ul class="text-muted-foreground mt-1 flex flex-col gap-0.5 pl-4">
                <li v-for="(t, i) in moduleProblems(m.unresolved)" :key="i" class="break-words">
                  {{ t }}
                </li>
              </ul>
            </details>
            <details v-if="m.diagnostics.length" class="mt-1">
              <summary class="cursor-pointer">
                {{ m.diagnostics.length }}
                {{ m.diagnostics.length === 1 ? 'diagnostic' : 'diagnostics' }}
              </summary>
              <ul class="text-muted-foreground mt-1 flex flex-col gap-0.5 pl-4">
                <li v-for="(t, i) in moduleProblems(m.diagnostics)" :key="i" class="break-words">
                  {{ t }}
                </li>
              </ul>
            </details>
          </li>
        </ul>
        <details v-if="cat.builtin_modules.length" class="mt-1">
          <summary class="cursor-pointer">Built-in standard modules</summary>
          <div class="mt-2 flex flex-col gap-2">
            <div class="flex flex-wrap gap-x-4 gap-y-1">
              <label v-for="b in cat.builtin_modules" :key="b" class="flex items-center gap-1.5">
                <input
                  v-model="builtin"
                  type="checkbox"
                  :value="b"
                  class="accent-[var(--primary)]"
                />
                <span class="font-mono text-[0.9rem]">{{ b }}</span>
              </label>
            </div>
            <div>
              <AppButton size="sm" :loading="reading.busy.value" @click="read"
                >Read again</AppButton
              >
            </div>
          </div>
        </details>
      </section>

      <p v-if="cat.truncated" class="text-status-warning">
        The lists were cut to keep the answer small. Use the search, or read fewer modules.
      </p>

      <div class="relative">
        <Search
          class="text-muted-foreground pointer-events-none absolute top-2 left-2.5 size-4"
          aria-hidden="true"
        />
        <AppInput
          v-model="query"
          placeholder="Search by name or description"
          class="pl-8"
          aria-label="Search objects"
          data-testid="mib-search"
        />
      </div>

      <section class="flex flex-col gap-1.5">
        <h3 class="font-medium">Values ({{ scalarList.length }})</h3>
        <p v-if="cat.scalars.length === 0" class="text-muted-foreground">
          No readable single values were found.
        </p>
        <p v-else-if="scalarList.length === 0" class="text-muted-foreground">
          No value matches the search.
        </p>
        <ul class="flex flex-col" data-testid="mib-scalars">
          <li
            v-for="s in scalarPage.visible"
            :key="objectKey(s.module, s.name)"
            class="border-border border-b py-1.5 last:border-b-0"
            :data-testid="`mib-scalar-${s.name}`"
          >
            <label class="flex items-start gap-2">
              <input
                type="checkbox"
                class="mt-1 accent-[var(--primary)]"
                :checked="scalarSel.has(objectKey(s.module, s.name))"
                @change="
                  toggleScalar(
                    objectKey(s.module, s.name),
                    ($event.target as HTMLInputElement).checked,
                  )
                "
              />
              <span class="flex min-w-0 flex-1 flex-col gap-0.5">
                <span class="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                  <span class="font-medium">{{ s.name }}</span>
                  <span :class="chip">{{ s.class }}</span>
                  <span v-if="isCounter(s.class)" class="text-muted-foreground">raw counter</span>
                  <span v-if="formatUnit(s.unit, s.scale)" class="text-muted-foreground">{{
                    formatUnit(s.unit, s.scale)
                  }}</span>
                  <span class="text-muted-foreground font-mono text-[0.85rem]">{{ s.oid }}</span>
                </span>
                <span
                  v-if="s.description"
                  class="text-muted-foreground truncate"
                  :title="s.description"
                  >{{ s.description }}</span
                >
              </span>
            </label>
          </li>
        </ul>
        <div v-if="scalarPage.hidden > 0">
          <AppButton size="sm" data-testid="mib-more-scalars" @click="scalarsShown += PAGE_SIZE"
            >Show more ({{ scalarPage.hidden }} left)</AppButton
          >
        </div>
      </section>

      <section class="flex flex-col gap-1.5">
        <h3 class="font-medium">Tables ({{ tableList.length }})</h3>
        <p v-if="cat.tables.length === 0" class="text-muted-foreground">No tables were found.</p>
        <p v-else-if="tableList.length === 0" class="text-muted-foreground">
          No table matches the search.
        </p>
        <ul class="flex flex-col gap-1.5" data-testid="mib-tables">
          <li
            v-for="(t, ti) in tablePage.visible"
            :key="objectKey(t.module, t.name)"
            class="border-border rounded-md border"
            :data-testid="`mib-table-${t.name}`"
          >
            <button
              type="button"
              class="hover:bg-accent flex w-full items-start gap-2 rounded-md px-3 py-1.5 text-left"
              :aria-expanded="openTables.has(objectKey(t.module, t.name))"
              :data-testid="`mib-table-toggle-${t.name}`"
              @click="toggleTable(t)"
            >
              <component
                :is="openTables.has(objectKey(t.module, t.name)) ? ChevronDown : ChevronRight"
                class="mt-0.5 size-4 shrink-0"
                aria-hidden="true"
              />
              <span class="flex min-w-0 flex-1 flex-col gap-0.5">
                <span class="flex flex-wrap items-baseline gap-x-2">
                  <span class="font-medium">{{ t.name }}</span>
                  <span class="text-muted-foreground"
                    >{{ t.columns.length }}
                    {{ t.columns.length === 1 ? 'column' : 'columns' }}</span
                  >
                  <span
                    v-if="choices[objectKey(t.module, t.name)]?.columns.length"
                    class="text-primary"
                    >{{ choices[objectKey(t.module, t.name)]!.columns.length }} chosen</span
                  >
                  <span v-if="tableProblems[objectKey(t.module, t.name)]" class="text-destructive"
                    >needs a row</span
                  >
                  <span class="text-muted-foreground font-mono text-[0.85rem]">{{ t.oid }}</span>
                </span>
                <span v-if="t.description" class="text-muted-foreground truncate">{{
                  t.description
                }}</span>
              </span>
            </button>

            <div
              v-if="openTables.has(objectKey(t.module, t.name))"
              class="border-border flex flex-col gap-3 border-t px-3 py-2"
            >
              <p v-if="t.index.length" class="text-muted-foreground">
                Index: <span class="font-mono">{{ t.index.join(', ') }}</span>
              </p>
              <fieldset class="flex flex-col">
                <legend class="mb-1 font-medium">Columns</legend>
                <label
                  v-for="c in t.columns"
                  :key="c.name"
                  class="border-border flex items-start gap-2 border-b py-1 last:border-b-0"
                >
                  <input
                    type="checkbox"
                    class="mt-1 accent-[var(--primary)]"
                    :checked="ch(t).columns.includes(c.name)"
                    :data-testid="`mib-col-${t.name}-${c.name}`"
                    @change="toggleColumn(t, c.name, ($event.target as HTMLInputElement).checked)"
                  />
                  <span class="flex min-w-0 flex-1 flex-col gap-0.5">
                    <span class="flex flex-wrap items-baseline gap-x-2">
                      <span class="font-medium">{{ c.name }}</span>
                      <span :class="chip">{{ c.class }}</span>
                      <span v-if="isCounter(c.class)" class="text-muted-foreground"
                        >raw counter</span
                      >
                      <span v-if="formatUnit(c.unit, c.scale)" class="text-muted-foreground">{{
                        formatUnit(c.unit, c.scale)
                      }}</span>
                    </span>
                    <span
                      v-if="c.description"
                      class="text-muted-foreground truncate"
                      :title="c.description"
                      >{{ c.description }}</span
                    >
                  </span>
                </label>
              </fieldset>

              <fieldset class="flex flex-col gap-2">
                <legend class="mb-1 font-medium">Row</legend>
                <label class="flex flex-wrap items-center gap-2">
                  <input
                    v-model="ch(t).mode"
                    type="radio"
                    :name="`mib-row-${ti}`"
                    value="index"
                    class="accent-[var(--primary)]"
                  />
                  <span class="w-20">By index</span>
                  <AppInput
                    v-model="ch(t).index"
                    mono
                    placeholder="1 or 1.4"
                    class="max-w-48"
                    aria-label="Row index"
                    :data-testid="`mib-row-index-${t.name}`"
                    @focus="ch(t).mode = 'index'"
                  />
                </label>
                <label class="flex flex-wrap items-center gap-2">
                  <input
                    v-model="ch(t).mode"
                    type="radio"
                    :name="`mib-row-${ti}`"
                    value="name"
                    class="accent-[var(--primary)]"
                    :data-testid="`mib-row-by-name-${t.name}`"
                  />
                  <span class="w-20">By name</span>
                  <AppInput
                    v-model="ch(t).name"
                    placeholder="eth0"
                    class="max-w-48"
                    aria-label="Row name"
                    :data-testid="`mib-row-name-${t.name}`"
                    @focus="ch(t).mode = 'name'"
                  />
                  <span class="text-muted-foreground">in column</span>
                  <AppSelect
                    v-model="ch(t).nameColumn"
                    class="max-w-56"
                    aria-label="Name column"
                    :options="textColumns(t).map((c) => ({ value: c.name, label: c.name }))"
                    :disabled="textColumns(t).length === 0"
                  />
                </label>
                <p v-if="textColumns(t).length === 0" class="text-muted-foreground">
                  This table has no text column to name a row by; use the index.
                </p>
              </fieldset>
              <p
                v-if="tableProblems[objectKey(t.module, t.name)]"
                class="text-destructive"
                role="alert"
              >
                {{ tableProblems[objectKey(t.module, t.name)] }}
              </p>
            </div>
          </li>
        </ul>
        <div v-if="tablePage.hidden > 0">
          <AppButton size="sm" data-testid="mib-more-tables" @click="tablesShown += PAGE_SIZE"
            >Show more ({{ tablePage.hidden }} left)</AppButton
          >
        </div>
      </section>
    </div>

    <!-- Review -->
    <div v-else-if="step === 'review'" class="flex flex-col gap-4" data-testid="mib-review">
      <section
        v-if="draftErrors.length"
        class="border-destructive/40 bg-destructive/10 rounded-md border px-3 py-2"
        data-testid="mib-draft-errors"
      >
        <p class="flex items-center gap-2 font-medium">
          <CircleAlert class="text-destructive size-4" aria-hidden="true" />
          {{ draftErrors.length }}
          {{ draftErrors.length === 1 ? 'selection' : 'selections' }} could not be made into a
          sensor
        </p>
        <ul class="mt-1 flex flex-col gap-0.5 pl-6">
          <li v-for="(e, i) in draftErrors" :key="i" class="break-words">
            <span class="font-medium">{{ e.label }}:</span> {{ e.message }}
          </li>
        </ul>
      </section>

      <p v-if="drafts.length === 0" class="text-muted-foreground">
        Nothing is left to add. Go back and change the selection.
      </p>

      <ul class="flex flex-col gap-2" data-testid="mib-drafts">
        <li
          v-for="(d, i) in drafts"
          :key="i"
          class="border-border flex flex-col gap-1.5 rounded-md border px-3 py-2"
          :data-testid="`mib-draft-${i}`"
        >
          <div class="flex flex-wrap items-center gap-2">
            <AppInput
              v-model="d.name"
              class="max-w-md flex-1"
              :aria-label="`Name of sensor ${i + 1}`"
              :disabled="d.status === 'created' || adding"
              :data-testid="`mib-draft-name-${i}`"
            />
            <span :class="chip">{{ kindName(d.kind) }}</span>
            <span
              v-if="d.status === 'created'"
              class="text-status-up flex items-center gap-1"
              :data-testid="`mib-draft-created-${i}`"
            >
              <CircleCheck class="size-4" aria-hidden="true" /> Created
            </span>
            <span v-else-if="d.status === 'adding'" class="text-muted-foreground">Adding...</span>
          </div>
          <ul v-if="d.notes.length" class="text-muted-foreground flex flex-col gap-0.5">
            <li v-for="(n, j) in d.notes" :key="j" class="break-words">{{ n }}</li>
          </ul>
          <p v-if="d.error" class="text-destructive break-words" role="alert">{{ d.error }}</p>
        </li>
      </ul>

      <p
        v-if="attempted && !adding"
        class="flex items-center gap-2 font-medium"
        role="status"
        data-testid="mib-result"
      >
        <CircleCheck v-if="failed === 0" class="text-status-up size-4" aria-hidden="true" />
        <CircleAlert v-else class="text-destructive size-4" aria-hidden="true" />
        <span>
          Created {{ created }} {{ created === 1 ? 'sensor' : 'sensors'
          }}<template v-if="failed"
            >; {{ failed }} could not be created. Change the name or go back, then add the
            rest.</template
          ><template v-else>.</template>
        </span>
      </p>
    </div>

    <template #footer>
      <template v-if="step === 'choose'">
        <AppButton @click="open = false">Cancel</AppButton>
        <AppButton
          variant="primary"
          :loading="reading.busy.value"
          :disabled="!canRead"
          data-testid="mib-read"
          @click="read"
          >Read</AppButton
        >
      </template>
      <template v-else-if="step === 'pick'">
        <span
          v-if="hasProblems"
          class="text-destructive mr-auto self-center"
          data-testid="mib-pick-problem"
          >Give the row of each table you chose columns from.</span
        >
        <span v-else class="text-muted-foreground mr-auto self-center" data-testid="mib-count"
          >{{ selections.length }} selected</span
        >
        <AppButton @click="step = 'choose'">Back</AppButton>
        <AppButton
          variant="primary"
          :loading="drafting.busy.value"
          :disabled="selections.length === 0 || hasProblems"
          data-testid="mib-review-button"
          @click="review"
          >Review</AppButton
        >
      </template>
      <template v-else>
        <AppButton :disabled="adding" data-testid="mib-back" @click="backToPick"
          >Change selection</AppButton
        >
        <AppButton v-if="finished" variant="primary" data-testid="mib-done" @click="open = false"
          >Done</AppButton
        >
        <AppButton
          v-else
          variant="primary"
          :loading="adding"
          :disabled="waiting === 0"
          data-testid="mib-add"
          @click="addAll"
          >{{
            failed
              ? `Add the remaining ${waiting}`
              : `Add ${waiting} ${waiting === 1 ? 'sensor' : 'sensors'}`
          }}</AppButton
        >
      </template>
    </template>
  </AppDialog>
</template>
