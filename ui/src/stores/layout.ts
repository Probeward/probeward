import { defineStore } from 'pinia'
import { computed, onBeforeUnmount, ref, watchEffect } from 'vue'

export interface Crumb {
  label: string
  to?: string
}

const SIDEBAR_KEY = 'probeward.sidebar'
/** Below this width the open sidebar would leave too little for the page beside it. */
export const NARROW_QUERY = '(max-width: 767px)'

function readCollapsed(): boolean {
  try {
    return localStorage.getItem(SIDEBAR_KEY) === 'collapsed'
  } catch {
    return false
  }
}

function narrowQuery(): MediaQueryList | null {
  try {
    return typeof window !== 'undefined' && window.matchMedia
      ? window.matchMedia(NARROW_QUERY)
      : null
  } catch {
    return null
  }
}

export const useLayoutStore = defineStore('layout', () => {
  const crumbs = ref<Crumb[]>([])
  /** The choice made on a wide screen, remembered in this browser. */
  const collapsedWide = ref(readCollapsed())
  const query = narrowQuery()
  const narrow = ref(query?.matches ?? false)
  /**
   * On a narrow screen the sidebar starts collapsed whatever was chosen on a wide one, and
   * opening it lasts until the next page or until the screen widens; it is not remembered, so
   * the wide choice stays as it was.
   */
  const openNarrow = ref(false)
  query?.addEventListener('change', (e) => {
    narrow.value = e.matches
    openNarrow.value = false
  })

  const collapsed = computed(() => (narrow.value ? !openNarrow.value : collapsedWide.value))

  function toggleSidebar() {
    if (narrow.value) {
      openNarrow.value = !openNarrow.value
      return
    }
    collapsedWide.value = !collapsedWide.value
    try {
      localStorage.setItem(SIDEBAR_KEY, collapsedWide.value ? 'collapsed' : 'open')
    } catch {
      /* per-visit only */
    }
  }

  /** After moving to another page on a narrow screen, the sidebar gets out of the way again. */
  function closeIfNarrow() {
    openNarrow.value = false
  }

  return { crumbs, collapsed, narrow, toggleSidebar, closeIfNarrow }
})

/** A page declares its breadcrumb; it is cleared when the page goes away. */
export function useCrumbs(build: () => Crumb[]) {
  const layout = useLayoutStore()
  watchEffect(() => {
    layout.crumbs = build()
  })
  onBeforeUnmount(() => {
    layout.crumbs = []
  })
}
