import { defineStore } from 'pinia'
import { ref } from 'vue'
import { ApiError } from '@/api/client'

export type ToastTone = 'info' | 'success' | 'error'

export interface Toast {
  id: number
  tone: ToastTone
  text: string
}

export const useToastStore = defineStore('toast', () => {
  const items = ref<Toast[]>([])
  let next = 1

  function push(tone: ToastTone, text: string, ms = 5000) {
    const id = next++
    items.value = [...items.value, { id, tone, text }].slice(-4)
    if (ms > 0) setTimeout(() => dismiss(id), ms)
  }

  function dismiss(id: number) {
    items.value = items.value.filter((t) => t.id !== id)
  }

  const info = (t: string) => push('info', t)
  const success = (t: string) => push('success', t)
  const error = (t: string) => push('error', t, 8000)
  /** Shows an API error the way the whole app does. */
  function fail(e: unknown, fallback = 'Something went wrong.') {
    error(e instanceof ApiError ? e.message : fallback)
  }

  return { items, push, dismiss, info, success, error, fail }
})
