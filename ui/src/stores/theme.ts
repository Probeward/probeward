import { defineStore } from 'pinia'
import { ref } from 'vue'

// Keep these keys in step with public/theme-init.js, which sets the class before first paint.
export const THEME_KEY = 'probeward.theme'
export const DENSITY_KEY = 'probeward.density'

export type Theme = 'dark' | 'light'
export type Density = 'comfortable' | 'compact'

function read(key: string): string | null {
  try {
    return localStorage.getItem(key)
  } catch {
    return null
  }
}

function write(key: string, value: string): void {
  try {
    localStorage.setItem(key, value)
  } catch {
    /* storage can be blocked; the choice then lasts for this page load only */
  }
}

/** Dark is the designed theme: it is the answer unless the system explicitly asks for light. */
export function systemTheme(): Theme {
  if (typeof window === 'undefined' || !window.matchMedia) return 'dark'
  if (window.matchMedia('(prefers-color-scheme: dark)').matches) return 'dark'
  if (window.matchMedia('(prefers-color-scheme: light)').matches) return 'light'
  return 'dark'
}

export function storedTheme(): Theme | null {
  const v = read(THEME_KEY)
  return v === 'dark' || v === 'light' ? v : null
}

export function applyTheme(theme: Theme): void {
  const root = document.documentElement
  root.classList.toggle('dark', theme === 'dark')
  root.style.colorScheme = theme
}

export function applyDensity(density: Density): void {
  const root = document.documentElement
  if (density === 'compact') root.setAttribute('data-density', 'compact')
  else root.removeAttribute('data-density')
}

export const useThemeStore = defineStore('theme', () => {
  const theme = ref<Theme>(storedTheme() ?? systemTheme())
  const density = ref<Density>(read(DENSITY_KEY) === 'compact' ? 'compact' : 'comfortable')

  function init(): void {
    applyTheme(theme.value)
    applyDensity(density.value)
    // Until the user chooses, keep following the system setting.
    if (typeof window !== 'undefined' && window.matchMedia) {
      window.matchMedia('(prefers-color-scheme: dark)').addEventListener?.('change', () => {
        if (storedTheme() === null) set(systemTheme(), false)
      })
    }
  }

  function set(next: Theme, remember = true): void {
    theme.value = next
    applyTheme(next)
    if (remember) write(THEME_KEY, next)
  }

  function toggle(): void {
    set(theme.value === 'dark' ? 'light' : 'dark')
  }

  function setDensity(next: Density): void {
    density.value = next
    applyDensity(next)
    write(DENSITY_KEY, next)
  }

  return { theme, density, init, set, toggle, setDensity }
})
