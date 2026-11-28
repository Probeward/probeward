import { defineStore } from 'pinia'
import { ref } from 'vue'
import { api } from '@/api/client'
import type { User } from '@/api/types'
import { useSessionStore } from './session'

/**
 * User names for "acknowledged by". The API lists users to admins only, so for anyone else
 * the signed-in user's own name is all that can be resolved.
 */
export const useUsersStore = defineStore('users', () => {
  const users = ref<User[]>([])
  let loaded = false

  async function ensure() {
    const session = useSessionStore()
    if (loaded || !session.can('admin')) return
    loaded = true
    try {
      users.value = await api.get('/api/v1/users')
    } catch {
      loaded = false
    }
  }

  function name(id: string | null | undefined): string {
    if (!id) return 'someone'
    const session = useSessionStore()
    if (session.user?.id === id) return 'you'
    const u = users.value.find((x) => x.id === id)
    return u ? (u.display_name ?? u.username) : 'another user'
  }

  function invalidate() {
    loaded = false
  }

  return { users, ensure, name, invalidate }
})
