import { computed, ref } from 'vue'
import { ApiError } from '@/api/client'

/**
 * State for one form submission: a busy flag, the last error, and the server's field messages
 * so each can be shown next to its field.
 */
export function useSubmit() {
  const busy = ref(false)
  const error = ref<ApiError | null>(null)

  /** Runs `fn`; returns its result, or `undefined` when it failed (the error is kept). */
  async function run<T>(fn: () => Promise<T>): Promise<T | undefined> {
    busy.value = true
    error.value = null
    try {
      return await fn()
    } catch (e) {
      error.value = e instanceof ApiError ? e : new ApiError(0, null)
      return undefined
    } finally {
      busy.value = false
    }
  }

  /** The server's message for a field, matched by its full name or by its last segment. */
  function field(name: string): string | undefined {
    const err = error.value
    if (!err) return undefined
    return err.fields.find((f) => f.field === name || f.field.endsWith(`.${name}`))?.message
  }

  /** The message to show above the form when no field explains the error. */
  const summary = computed(() => {
    const err = error.value
    if (!err) return null
    return err.fields.length === 0 ? err.message : null
  })

  function reset() {
    error.value = null
  }

  return { busy, error, run, field, summary, reset }
}
