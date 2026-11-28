import { afterEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { DENSITY_KEY, storedTheme, systemTheme, THEME_KEY, useThemeStore } from './theme'

function systemPrefers(scheme: 'dark' | 'light' | 'none') {
  vi.stubGlobal(
    'matchMedia',
    vi.fn((query: string) => ({
      matches: scheme !== 'none' && query.includes(scheme),
      media: query,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    })),
  )
}

afterEach(() => vi.unstubAllGlobals())

function fresh() {
  setActivePinia(createPinia())
  const store = useThemeStore()
  store.init()
  return store
}

describe('theme store', () => {
  it('follows the system setting on a first visit', () => {
    systemPrefers('light')
    const store = fresh()
    expect(store.theme).toBe('light')
    expect(document.documentElement.classList.contains('dark')).toBe(false)
    expect(localStorage.getItem(THEME_KEY)).toBeNull()
  })

  it('is dark on a first visit when the system says dark, or says nothing', () => {
    systemPrefers('dark')
    expect(fresh().theme).toBe('dark')
    systemPrefers('none')
    expect(fresh().theme).toBe('dark')
    expect(systemTheme()).toBe('dark')
  })

  it('toggles the dark class on the root element', () => {
    systemPrefers('dark')
    const store = fresh()
    expect(document.documentElement.classList.contains('dark')).toBe(true)
    store.toggle()
    expect(store.theme).toBe('light')
    expect(document.documentElement.classList.contains('dark')).toBe(false)
    expect(document.documentElement.style.colorScheme).toBe('light')
    store.toggle()
    expect(document.documentElement.classList.contains('dark')).toBe(true)
  })

  it('remembers the choice and prefers it to the system setting next time', () => {
    systemPrefers('dark')
    fresh().toggle()
    expect(localStorage.getItem(THEME_KEY)).toBe('light')
    expect(storedTheme()).toBe('light')
    const again = fresh()
    expect(again.theme).toBe('light')
    expect(document.documentElement.classList.contains('dark')).toBe(false)
  })

  it('ignores a stored value it does not know', () => {
    systemPrefers('light')
    localStorage.setItem(THEME_KEY, 'purple')
    expect(fresh().theme).toBe('light')
  })

  it('still works when storage is blocked', () => {
    systemPrefers('dark')
    const original = Storage.prototype.setItem
    Storage.prototype.setItem = () => {
      throw new Error('blocked')
    }
    try {
      const store = fresh()
      expect(() => store.toggle()).not.toThrow()
      expect(store.theme).toBe('light')
    } finally {
      Storage.prototype.setItem = original
    }
  })

  it('switches density through an attribute on the root element and remembers it', () => {
    systemPrefers('dark')
    const store = fresh()
    store.setDensity('compact')
    expect(document.documentElement.getAttribute('data-density')).toBe('compact')
    expect(localStorage.getItem(DENSITY_KEY)).toBe('compact')
    expect(fresh().density).toBe('compact')
    store.setDensity('comfortable')
    expect(document.documentElement.hasAttribute('data-density')).toBe(false)
  })
})
