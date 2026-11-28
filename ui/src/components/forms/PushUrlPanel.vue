<script setup lang="ts">
import { ref } from 'vue'
import { Check, Copy } from '@lucide/vue'
import AppButton from '@/components/ui/AppButton.vue'
import { copyText } from '@/lib/clipboard'
import { pushExamples } from '@/lib/pushExamples'

// What a person sees once, when a push sensor's URL is created or its token rotated.
const props = defineProps<{ url: string; rotated?: boolean }>()

const copied = ref<string | null>(null)
async function copy(id: string, text: string) {
  copied.value = (await copyText(text)) ? id : null
  if (copied.value) setTimeout(() => (copied.value = null), 2000)
}
const examples = pushExamples(props.url)
</script>

<template>
  <div class="flex flex-col gap-3" data-testid="push-url-panel">
    <p
      class="border-border bg-muted rounded-md border p-2.5 text-[0.92rem]"
      role="status"
      data-testid="push-url-once"
    >
      This is the only time the URL is shown. Anyone who has it can report for this sensor, so keep
      it like a password.<template v-if="rotated"> The previous URL no longer works.</template>
    </p>
    <div class="flex flex-col gap-1">
      <span class="font-label">Push URL</span>
      <div class="flex gap-2">
        <input
          :value="url"
          readonly
          class="border-input bg-background h-7.5 min-w-0 flex-1 rounded-md border px-2 font-mono text-[0.85rem]"
          aria-label="Push URL"
          data-testid="push-url"
          @focus="($event.target as HTMLInputElement).select()"
        />
        <AppButton data-testid="copy-push-url" @click="copy('url', url)">
          <component :is="copied === 'url' ? Check : Copy" class="size-3.5" aria-hidden="true" />
          {{ copied === 'url' ? 'Copied' : 'Copy' }}
        </AppButton>
      </div>
    </div>
    <div v-for="e in examples" :key="e.id" class="flex flex-col gap-1">
      <div class="flex items-baseline justify-between gap-2">
        <span class="font-medium">{{ e.title }}</span>
        <button
          class="text-muted-foreground hover:text-foreground text-[0.85rem] underline underline-offset-2"
          :data-testid="`copy-${e.id}`"
          @click="copy(e.id, e.text)"
        >
          {{ copied === e.id ? 'Copied' : 'Copy' }}
        </button>
      </div>
      <p class="text-muted-foreground text-[0.88rem]">{{ e.note }}</p>
      <pre
        class="bg-muted overflow-x-auto rounded-md p-2.5 font-mono text-[0.8rem] leading-snug"
        :data-testid="`example-${e.id}`"
        >{{ e.text }}</pre>
    </div>
  </div>
</template>
