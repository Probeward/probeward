import { afterEach, beforeEach } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'

beforeEach(() => {
  setActivePinia(createPinia())
  localStorage.clear()
  document.documentElement.className = ''
  document.documentElement.removeAttribute('data-density')
})

afterEach(() => {
  document.body.innerHTML = ''
})
