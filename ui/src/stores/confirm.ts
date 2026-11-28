import { defineStore } from 'pinia'
import { ref } from 'vue'

export interface ConfirmRequest {
  title: string
  message?: string
  /** Extra lines, for example what a delete will remove. */
  details?: string[]
  confirmLabel?: string
  destructive?: boolean
}

/** One confirmation dialog for the whole app. `ask` resolves true when the user confirms. */
export const useConfirmStore = defineStore('confirm', () => {
  const request = ref<ConfirmRequest | null>(null)
  let resolver: ((ok: boolean) => void) | null = null

  function ask(r: ConfirmRequest): Promise<boolean> {
    resolver?.(false)
    request.value = r
    return new Promise((resolve) => {
      resolver = resolve
    })
  }

  function answer(ok: boolean) {
    request.value = null
    resolver?.(ok)
    resolver = null
  }

  return { request, ask, answer }
})
