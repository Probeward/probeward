import { onBeforeUnmount, onMounted, ref, watch, type Ref } from 'vue'
import { ApiError } from '@/api/client'
import { needsFullRefetch } from './live'
import { useLiveStore } from '@/stores/live'

/**
 * Loads one resource for a page and keeps it fresh: it reloads when the id changes, and when the
 * tree changes or the live connection came back (so a rename elsewhere shows up without a
 * reload). `data` keeps the last good value while a reload is under way.
 */
export function useDetail<T>(id: () => string, fetcher: (id: string) => Promise<T>) {
  const data = ref<T | null>(null) as Ref<T | null>
  const loading = ref(true)
  const error = ref<ApiError | null>(null)
  let timer: ReturnType<typeof setTimeout> | null = null
  let generation = 0

  async function load() {
    const mine = ++generation
    try {
      const r = await fetcher(id())
      if (mine !== generation) return
      data.value = r
      error.value = null
    } catch (e) {
      if (mine !== generation) return
      error.value = e instanceof ApiError ? e : new ApiError(0, null)
    } finally {
      if (mine === generation) loading.value = false
    }
  }

  function reloadSoon() {
    if (timer) clearTimeout(timer)
    timer = setTimeout(() => void load(), 200)
  }

  let unsubscribe: (() => void) | null = null
  onMounted(() => {
    void load()
    unsubscribe = useLiveStore().subscribe((m) => {
      if (needsFullRefetch(m) || m.type === 'tree_changed' || m.type === 'settings_changed')
        reloadSoon()
    })
  })
  onBeforeUnmount(() => {
    unsubscribe?.()
    if (timer) clearTimeout(timer)
  })
  watch(id, () => {
    data.value = null
    loading.value = true
    void load()
  })

  return { data, loading, error, reload: load }
}
