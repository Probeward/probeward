import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { NARROW_QUERY, useLayoutStore } from './layout'

type Listener = (e: { matches: boolean }) => void

/** A screen whose width can be changed while the store watches it. */
function screen(narrow: boolean) {
  const listeners: Listener[] = []
  const list = {
    matches: narrow,
    media: NARROW_QUERY,
    addEventListener: (_: string, l: Listener) => listeners.push(l),
  }
  vi.stubGlobal('matchMedia', (q: string) => (q === NARROW_QUERY ? list : { matches: false }))
  return {
    resize(n: boolean) {
      list.matches = n
      for (const l of listeners) l({ matches: n })
    },
  }
}

beforeEach(() => {
  localStorage.clear()
  setActivePinia(createPinia())
})
afterEach(() => vi.unstubAllGlobals())

describe('the sidebar', () => {
  it('is collapsed on a narrow screen even when it was left open on a wide one', () => {
    localStorage.setItem('probeward.sidebar', 'open')
    screen(true)
    const layout = useLayoutStore()
    expect(layout.collapsed).toBe(true)
    // It can still be opened, for this visit only.
    layout.toggleSidebar()
    expect(layout.collapsed).toBe(false)
    expect(localStorage.getItem('probeward.sidebar')).toBe('open')
    // Moving to another page puts it away again.
    layout.closeIfNarrow()
    expect(layout.collapsed).toBe(true)
  })

  it('keeps the choice made on a wide screen', () => {
    const s = screen(false)
    const layout = useLayoutStore()
    expect(layout.collapsed).toBe(false)
    layout.toggleSidebar()
    expect(layout.collapsed).toBe(true)
    expect(localStorage.getItem('probeward.sidebar')).toBe('collapsed')
    layout.toggleSidebar()
    expect(layout.collapsed).toBe(false)
    // Narrowing the window collapses it; widening it again brings back the choice.
    s.resize(true)
    expect(layout.collapsed).toBe(true)
    s.resize(false)
    expect(layout.collapsed).toBe(false)
    expect(localStorage.getItem('probeward.sidebar')).toBe('open')
  })
})
