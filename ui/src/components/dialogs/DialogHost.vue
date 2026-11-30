<script setup lang="ts">
import { useDialogsStore } from '@/stores/dialogs'
import AckDialog from './AckDialog.vue'
import DeviceDialog from './DeviceDialog.vue'
import ExportDialog from './ExportDialog.vue'
import ImportDialog from './ImportDialog.vue'
import GroupDialog from './GroupDialog.vue'
import MibImportDialog from './MibImportDialog.vue'
import MoveDialog from './MoveDialog.vue'
import PauseDialog from './PauseDialog.vue'
import SensorDialog from './SensorDialog.vue'

const dialogs = useDialogsStore()
</script>

<template>
  <template v-if="dialogs.current">
    <PauseDialog
      v-if="dialogs.current.type === 'pause'"
      :target="dialogs.current.target"
      @close="dialogs.close()"
    />
    <AckDialog
      v-else-if="dialogs.current.type === 'acknowledge'"
      :sensor-id="dialogs.current.sensorId"
      :incident-id="dialogs.current.incidentId"
      :label="dialogs.current.label"
      @close="dialogs.close()"
    />
    <GroupDialog
      v-else-if="dialogs.current.type === 'create_group'"
      :parent="dialogs.current.parent"
      @close="dialogs.close()"
    />
    <DeviceDialog
      v-else-if="dialogs.current.type === 'create_device'"
      :parent="dialogs.current.parent"
      @close="dialogs.close()"
    />
    <SensorDialog
      v-else-if="dialogs.current.type === 'create_sensor'"
      :device-id="dialogs.current.deviceId"
      :device-name="dialogs.current.deviceName"
      @close="dialogs.close()"
    />
    <MibImportDialog
      v-else-if="dialogs.current.type === 'mib_import'"
      :device-id="dialogs.current.deviceId"
      :device-name="dialogs.current.deviceName"
      @close="dialogs.close()"
    />
    <GroupDialog
      v-else-if="dialogs.current.type === 'edit' && dialogs.current.target.kind === 'group'"
      :edit="dialogs.current.target"
      @close="dialogs.close()"
    />
    <DeviceDialog
      v-else-if="dialogs.current.type === 'edit' && dialogs.current.target.kind === 'device'"
      :edit="dialogs.current.target"
      @close="dialogs.close()"
    />
    <MoveDialog
      v-else-if="dialogs.current.type === 'move'"
      :target="dialogs.current.target"
      @close="dialogs.close()"
    />
    <ExportDialog
      v-else-if="dialogs.current.type === 'export'"
      :id="dialogs.current.id"
      :kind="dialogs.current.kind"
      :name="dialogs.current.name"
      @close="dialogs.close()"
    />
    <ImportDialog
      v-else-if="dialogs.current.type === 'import'"
      :under="dialogs.current.under"
      @close="dialogs.close()"
    />
  </template>
</template>
