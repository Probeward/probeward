import { ref, type Ref } from 'vue'
import { ApiError } from '@/api/client'

interface Page<T> {
  items: T[]
  next_cursor?: string | null
}

/**
 * Keyset paging for the timeline, audit log and closed incidents: `load` starts over, `more`
 * appends the next page. A stale response from a superseded load is dropped.
 */
export function usePaged<T>(fetchPage: (cursor: string | undefined) => Promise<Page<T>>) {
  const items = ref<T[]>([]) as Ref<T[]>
  const cursor = ref<string | null>(null)
  const loading = ref(false)
  const loadingMore = ref(false)
  const error = ref<ApiError | null>(null)
  const loaded = ref(false)
  let generation = 0

  async function load() {
    const mine = ++generation
    loading.value = !loaded.value
    error.value = null
    try {
      const page = await fetchPage(undefined)
      if (mine !== generation) return
      items.value = page.items
      cursor.value = page.next_cursor ?? null
      loaded.value = true
    } catch (e) {
      if (mine !== generation) return
      error.value = e instanceof ApiError ? e : new ApiError(0, null)
    } finally {
      if (mine === generation) loading.value = false
    }
  }

  async function more() {
    if (!cursor.value || loadingMore.value) return
    const mine = generation
    loadingMore.value = true
    try {
      const page = await fetchPage(cursor.value)
      if (mine !== generation) return
      items.value = [...items.value, ...page.items]
      cursor.value = page.next_cursor ?? null
    } catch (e) {
      error.value = e instanceof ApiError ? e : new ApiError(0, null)
    } finally {
      loadingMore.value = false
    }
  }

  return { items, cursor, loading, loadingMore, error, loaded, load, more }
}
