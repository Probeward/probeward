import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { api, ApiError } from '@/api/client'
import type { Action, Role, User } from '@/api/types'

export type SessionState = 'unknown' | 'setup' | 'anonymous' | 'second_factor' | 'authenticated'

/** The action on the root that stands for each global role, for the global pages. */
const GLOBAL_NEED: Record<Role, Action> = {
  viewer: 'read',
  operator: 'configure',
  admin: 'administer',
}

export const useSessionStore = defineStore('session', () => {
  const state = ref<SessionState>('unknown')
  const user = ref<User | null>(null)
  /** What the user may do on the root: the global pages. Empty for branch-only users. */
  const globalActions = ref<Action[]>([])

  const role = computed<Role | null>(() => user.value?.role ?? null)
  const isAuthenticated = computed(() => state.value === 'authenticated')

  /** Whether the user holds this action on the root, as the server says. */
  function holds(a: Action): boolean {
    return globalActions.value.includes(a)
  }

  /**
   * Whether the user has at least this role on the whole tree. Only for global pages; what a
   * user may do on a node comes with the node (`useTreeStore().may`).
   */
  function can(min: Role): boolean {
    return holds(GLOBAL_NEED[min])
  }

  function accept(info: {
    authenticated: boolean
    second_factor_required: boolean
    user?: User | null
    global_actions?: Action[]
  }) {
    user.value = info.user ?? null
    globalActions.value = info.global_actions ?? []
    if (info.authenticated) state.value = 'authenticated'
    else if (info.second_factor_required) state.value = 'second_factor'
    else state.value = 'anonymous'
  }

  /** Asks the server who we are, and whether first-run setup is still needed. */
  async function load(): Promise<void> {
    try {
      const setup = await api.get('/api/v1/setup')
      if (setup.needed) {
        state.value = 'setup'
        user.value = null
        return
      }
      accept(await api.get('/api/v1/auth/session'))
    } catch (e) {
      // A server that cannot be reached is not a reason to show the login form as if we knew.
      if (e instanceof ApiError && e.status === 0) throw e
      state.value = 'anonymous'
      user.value = null
    }
  }

  async function setup(username: string, password: string, displayName?: string) {
    accept(
      await api.post('/api/v1/setup', { username, password, display_name: displayName || null }),
    )
  }

  /** The login answer says who; the session says what they may do. */
  async function signedIn(info: Parameters<typeof accept>[0]) {
    accept(info)
    if (state.value === 'authenticated') accept(await api.get('/api/v1/auth/session'))
  }

  async function login(username: string, password: string) {
    await signedIn(await api.post('/api/v1/auth/login', { username, password }))
  }

  async function secondFactor(input: { code?: string; recovery_code?: string }) {
    await signedIn(await api.post('/api/v1/auth/login/second-factor', input))
  }

  /** Grants changed while signed in: what is offered changes with them. */
  async function refresh() {
    if (state.value !== 'authenticated') return
    try {
      accept(await api.get('/api/v1/auth/session'))
    } catch {
      // The next request that fails says what is wrong; this is only a refresh.
    }
  }

  async function logout() {
    try {
      await api.post('/api/v1/auth/logout', undefined)
    } finally {
      state.value = 'anonymous'
      user.value = null
      globalActions.value = []
    }
  }

  /** Used when a request answered 401: the session is gone. */
  function expire() {
    if (state.value === 'authenticated') state.value = 'anonymous'
    user.value = null
    globalActions.value = []
  }

  return {
    state,
    user,
    role,
    globalActions,
    isAuthenticated,
    holds,
    can,
    refresh,
    load,
    setup,
    login,
    secondFactor,
    logout,
    expire,
    accept,
  }
})
