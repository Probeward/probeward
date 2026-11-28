<script setup lang="ts">
import {
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuPortal,
  DropdownMenuRoot,
  DropdownMenuTrigger,
} from 'reka-ui'
import { useRouter } from 'vue-router'
import { ChevronDown, KeyRound, LogOut, ShieldCheck } from '@lucide/vue'
import { useSessionStore } from '@/stores/session'

const session = useSessionStore()
const router = useRouter()

async function logout() {
  await session.logout()
  await router.replace({ name: 'login' })
}

const item =
  'data-[highlighted]:bg-accent flex cursor-pointer items-center gap-2 rounded px-2 py-1.5 outline-none'
</script>

<template>
  <DropdownMenuRoot>
    <DropdownMenuTrigger
      class="hover:bg-accent flex items-center gap-1.5 rounded-md px-2 py-1"
      data-testid="user-menu"
    >
      <span class="font-mono text-[0.92rem]">{{ session.user?.username }}</span>
      <span class="font-label">{{ session.role }}</span>
      <ChevronDown class="text-muted-foreground size-3.5" aria-hidden="true" />
    </DropdownMenuTrigger>
    <DropdownMenuPortal>
      <DropdownMenuContent
        align="end"
        :side-offset="6"
        class="bg-popover text-popover-foreground border-border z-50 min-w-48 rounded-md border p-1 shadow-lg"
      >
        <DropdownMenuItem
          :class="item"
          @select="router.push({ name: 'account', hash: '#password' })"
        >
          <KeyRound class="size-4" aria-hidden="true" /> Change password
        </DropdownMenuItem>
        <DropdownMenuItem
          :class="item"
          @select="router.push({ name: 'account', hash: '#two-factor' })"
        >
          <ShieldCheck class="size-4" aria-hidden="true" /> Two-factor login
        </DropdownMenuItem>
        <DropdownMenuItem :class="item" data-testid="logout" @select="logout">
          <LogOut class="size-4" aria-hidden="true" /> Log out
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenuPortal>
  </DropdownMenuRoot>
</template>
