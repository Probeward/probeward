import { defineStore } from 'pinia'
import { ref } from 'vue'
import type { ParentRef } from '@/api/types'
import type { NodeType } from '@/lib/treeModel'

/** What a node dialog needs to know about the node it acts on. */
export interface Target {
  kind: NodeType
  id: string
  name: string
  version: number
}

export type DialogState =
  | { type: 'pause'; target: Target }
  | { type: 'acknowledge'; sensorId?: string; incidentId?: string; label: string }
  | { type: 'create_group'; parent: ParentRef }
  | { type: 'create_device'; parent: ParentRef }
  | { type: 'create_sensor'; deviceId: string; deviceName: string }
  | { type: 'mib_import'; deviceId: string; deviceName: string }
  | { type: 'edit'; target: Target }
  | { type: 'move'; target: Target }
  | { type: 'export'; kind: NodeType | 'tree'; id: string | null; name: string }
  | { type: 'import'; under?: { id: string; name: string } }

/** One host component renders whichever dialog is current, so any page can open any of them. */
export const useDialogsStore = defineStore('dialogs', () => {
  const current = ref<DialogState | null>(null)
  function open(d: DialogState) {
    current.value = d
  }
  function close() {
    current.value = null
  }
  return { current, open, close }
})
