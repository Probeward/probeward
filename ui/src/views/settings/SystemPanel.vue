<script setup lang="ts">
import { computed, onMounted } from 'vue'
import { CircleAlert, CircleCheck } from '@lucide/vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { ageOf, formatBytes, formatDateTime, formatDuration } from '@/lib/format'
import { useNow } from '@/lib/useNow'
import { useSystemStore } from '@/stores/system'

const system = useSystemStore()
onMounted(() => void system.fetchStatus())

const now = useNow()
const s = computed(() => system.status)
const disk = computed(() => s.value?.disk ?? null)
const engine = computed(() => s.value?.runtime.engine ?? null)
const delivery = computed(() => s.value?.runtime.delivery ?? null)
const heartbeat = computed(() => s.value?.runtime.heartbeat ?? null)

function when(iso: string | null | undefined): string {
  const age = ageOf(iso, now.value)
  return age ? `${age} ago (${formatDateTime(iso)})` : 'never'
}

/** What the heartbeat line says: configured or not, and whether the last one went out. */
const heartbeatLine = computed(() => {
  const h = heartbeat.value
  if (s.value?.heartbeat_missing || (h && !h.configured))
    return 'No heartbeat destination is configured, so nobody outside hears if this server stops.'
  if (!h) return 'A heartbeat destination is configured.'
  if (h.withheld_reason) return `Last heartbeat not sent: ${h.withheld_reason}`
  if (h.last_error) return `Last heartbeat failed: ${h.last_error}`
  if (h.last_success_at) return `Last sent ${ageOf(h.last_success_at, now.value)} ago.`
  return 'Configured; none sent yet.'
})
const heartbeatOk = computed(() => {
  const h = heartbeat.value
  if (s.value?.heartbeat_missing) return false
  return !h || (h.configured && !h.withheld_reason && !h.last_error)
})

/** The telemetry line: off, or where it goes and how the last exports went. */
const telemetry = computed(() => s.value?.telemetry ?? null)
const telemetryFailing = computed(() => telemetry.value?.state === 'failing')
const telemetryLine = computed(() => {
  const t = telemetry.value
  if (!t || !t.enabled) return 'Off.'
  const where = `On, to ${t.endpoint ?? 'a collector'}, ${t.signals.join('/')}.`
  const dropped = t.dropped > 0 ? ` ${t.dropped.toLocaleString('en-GB')} dropped.` : ''
  if (t.state === 'failing') {
    const why = t.failure ? ` (${t.failure})` : ''
    return `${where} Failing since ${formatDateTime(t.failing_since)}${why}.${dropped}`
  }
  if (t.last_export_at)
    return `${where} Last export ${ageOf(t.last_export_at, now.value)} ago.${dropped}`
  return `${where} Nothing sent yet.${dropped}`
})
</script>

<template>
  <StateBlock v-if="!s && !system.error" state="loading" />
  <StateBlock
    v-else-if="!s"
    state="error"
    :message="system.error?.message"
    @retry="system.fetchStatus()"
  />
  <div v-else class="grid gap-4 md:grid-cols-2" data-testid="system-status">
    <section class="bg-card border-border rounded-lg border p-4">
      <h2 class="font-label mb-3">Health</h2>
      <ul class="flex flex-col gap-2.5">
        <li class="flex items-start gap-2">
          <component
            :is="s.database_ok ? CircleCheck : CircleAlert"
            class="mt-0.5 size-4 shrink-0"
            :style="{ color: s.database_ok ? 'var(--status-up)' : 'var(--status-down)' }"
            aria-hidden="true"
          />
          <span
            ><strong>Database</strong
            ><span class="text-muted-foreground block">{{
              s.database_ok ? 'Reachable.' : 'Not answering.'
            }}</span></span
          >
        </li>
        <li class="flex items-start gap-2">
          <component
            :is="s.runtime.attached && s.runtime.healthy ? CircleCheck : CircleAlert"
            class="mt-0.5 size-4 shrink-0"
            :style="{
              color:
                s.runtime.attached && s.runtime.healthy ? 'var(--status-up)' : 'var(--status-down)',
            }"
            aria-hidden="true"
          />
          <span>
            <strong>Monitoring runtime</strong>
            <span class="text-muted-foreground block">
              {{
                !s.runtime.attached
                  ? 'Not running.'
                  : s.runtime.healthy
                    ? 'Running.'
                    : 'Running but not keeping up.'
              }}
              {{ s.runtime.detail }}
            </span>
          </span>
        </li>
        <li class="flex items-start gap-2">
          <component
            :is="heartbeatOk ? CircleCheck : CircleAlert"
            class="mt-0.5 size-4 shrink-0"
            :style="{ color: heartbeatOk ? 'var(--status-up)' : 'var(--status-warning)' }"
            aria-hidden="true"
          />
          <span>
            <strong>Heartbeat</strong>
            <span class="text-muted-foreground block" data-testid="heartbeat-line">{{
              heartbeatLine
            }}</span>
          </span>
        </li>
        <li class="flex items-start gap-2" data-testid="telemetry">
          <component
            :is="telemetryFailing ? CircleAlert : CircleCheck"
            class="mt-0.5 size-4 shrink-0"
            :style="{ color: telemetryFailing ? 'var(--status-warning)' : 'var(--status-up)' }"
            aria-hidden="true"
          />
          <span>
            <strong>Telemetry export</strong>
            <span class="text-muted-foreground block" data-testid="telemetry-line">{{
              telemetryLine
            }}</span>
          </span>
        </li>
        <li v-if="s.audit_misses > 0" class="flex items-start gap-2">
          <CircleAlert
            class="mt-0.5 size-4 shrink-0"
            style="color: var(--status-down)"
            aria-hidden="true"
          />
          <span>
            <strong>Audit</strong>
            <span class="text-muted-foreground block"
              >{{ s.audit_misses }} changes since start were not audited. Check the server
              log.</span
            >
          </span>
        </li>
      </ul>
    </section>

    <section class="bg-card border-border rounded-lg border p-4">
      <h2 class="font-label mb-3">This server</h2>
      <dl class="grid grid-cols-[9rem_1fr] gap-y-1.5">
        <dt class="text-muted-foreground">Version</dt>
        <dd class="font-mono" data-testid="version">{{ s.version }}</dd>
        <dt class="text-muted-foreground">Started</dt>
        <dd class="font-mono">{{ formatDateTime(s.started_at) }}</dd>
        <dt class="text-muted-foreground">Uptime</dt>
        <dd class="font-mono">{{ formatDuration(s.uptime_secs) }}</dd>
        <dt class="text-muted-foreground">Probes</dt>
        <dd class="font-mono">{{ s.probes }}</dd>
        <dt class="text-muted-foreground">Devices</dt>
        <dd class="font-mono">{{ s.devices }}</dd>
        <dt class="text-muted-foreground">Sensors</dt>
        <dd class="font-mono">{{ s.sensors.toLocaleString('en-GB') }}</dd>
        <dt class="text-muted-foreground">Open incidents</dt>
        <dd class="font-mono">{{ s.open_incidents }}</dd>
        <dt class="text-muted-foreground">Live viewers</dt>
        <dd class="font-mono">{{ s.event_subscribers }}</dd>
      </dl>
    </section>

    <section class="bg-card border-border rounded-lg border p-4" data-testid="engine">
      <h2 class="font-label mb-3">Engine</h2>
      <p v-if="!engine" class="text-muted-foreground">
        The monitoring runtime is not running, so nothing is polled.
      </p>
      <dl v-else class="grid grid-cols-[11rem_1fr] gap-y-1.5">
        <dt class="text-muted-foreground">Loop</dt>
        <dd>
          {{ engine.loop_alive ? 'running' : 'stopped' }}, last pass
          {{ when(engine.last_iteration_at) }}
        </dd>
        <dt class="text-muted-foreground">Timer lag</dt>
        <dd class="font-mono">{{ engine.lag_ms }} ms</dd>
        <dt class="text-muted-foreground">Polls</dt>
        <dd class="font-mono">
          {{ engine.polls_started.toLocaleString('en-GB') }} started,
          {{ engine.polls_in_flight }} in flight
        </dd>
        <dt class="text-muted-foreground">Samples</dt>
        <dd class="font-mono">
          {{ engine.samples_written.toLocaleString('en-GB') }} written,
          {{ engine.samples_pending }} waiting, {{ engine.samples_dropped }} dropped
        </dd>
        <dt class="text-muted-foreground">Journal</dt>
        <dd class="font-mono">
          {{ engine.journal_pending }} waiting, {{ engine.journal_skipped }} skipped
        </dd>
        <dt class="text-muted-foreground">Configuration</dt>
        <dd>
          revision <span class="font-mono">{{ engine.config_revision }}</span>
          <span v-if="engine.config_error" class="text-destructive block"
            >Refused: {{ engine.config_error }}</span
          >
        </dd>
        <dt class="text-muted-foreground">State snapshot</dt>
        <dd>
          {{ when(engine.last_snapshot_at) }},
          <span class="font-mono">{{ formatBytes(engine.snapshot_bytes) }}</span>
        </dd>
        <template v-if="engine.last_write_error">
          <dt class="text-muted-foreground">Last write error</dt>
          <dd class="text-destructive">{{ engine.last_write_error }}</dd>
        </template>
      </dl>
    </section>

    <section class="bg-card border-border rounded-lg border p-4" data-testid="delivery">
      <h2 class="font-label mb-3">Notification delivery and heartbeat</h2>
      <p v-if="!delivery" class="text-muted-foreground">
        The monitoring runtime is not running, so no notification is sent.
      </p>
      <dl v-else class="grid grid-cols-[11rem_1fr] gap-y-1.5">
        <dt class="text-muted-foreground">Delivery</dt>
        <dd>
          <span :class="delivery.healthy ? '' : 'text-destructive'">{{ delivery.detail }}</span>
        </dd>
        <dt class="text-muted-foreground">Sent</dt>
        <dd class="font-mono">
          {{ delivery.delivered }} delivered, {{ delivery.retried }} retried,
          {{ delivery.exhausted }} gave up
        </dd>
        <dt class="text-muted-foreground">Now</dt>
        <dd class="font-mono">
          {{ delivery.in_flight }} in flight, {{ delivery.overdue }} overdue
        </dd>
        <dt class="text-muted-foreground">Last pass</dt>
        <dd>{{ when(delivery.last_pass_at) }}</dd>
      </dl>
      <dl
        v-if="heartbeat && heartbeat.configured"
        class="border-border mt-3 grid grid-cols-[11rem_1fr] gap-y-1.5 border-t pt-3"
        data-testid="heartbeat"
      >
        <dt class="text-muted-foreground">Heartbeat URL</dt>
        <dd class="font-mono break-all">{{ heartbeat.url_masked }}</dd>
        <dt class="text-muted-foreground">Every</dt>
        <dd class="font-mono">
          {{ heartbeat.interval_secs != null ? formatDuration(heartbeat.interval_secs) : '?' }}
        </dd>
        <dt class="text-muted-foreground">Last attempt</dt>
        <dd>{{ when(heartbeat.last_attempt_at) }}</dd>
        <dt class="text-muted-foreground">Last success</dt>
        <dd>{{ when(heartbeat.last_success_at) }}</dd>
        <template v-if="heartbeat.withheld_reason">
          <dt class="text-muted-foreground">Withheld because</dt>
          <dd style="color: var(--status-warning)">{{ heartbeat.withheld_reason }}</dd>
        </template>
        <template v-if="heartbeat.last_error">
          <dt class="text-muted-foreground">Last error</dt>
          <dd class="text-destructive">{{ heartbeat.last_error }}</dd>
        </template>
      </dl>
    </section>

    <section class="bg-card border-border rounded-lg border p-4 md:col-span-2" data-testid="disk">
      <h2 class="font-label mb-3">Disk and retention</h2>
      <p v-if="!disk" class="text-muted-foreground">Disk figures are not available yet.</p>
      <dl v-else class="grid gap-y-1.5 sm:grid-cols-[14rem_1fr]">
        <dt class="text-muted-foreground">Database size</dt>
        <dd class="font-mono">{{ formatBytes(disk.database_bytes) }}</dd>
        <dt class="text-muted-foreground">Raw scan results</dt>
        <dd class="font-mono" data-testid="disk-level-raw">
          {{ formatBytes(disk.scan_bytes) }}, kept {{ disk.raw_retention_days }} days
        </dd>
        <template v-for="l in disk.rollups" :key="l.level">
          <dt class="text-muted-foreground">
            {{ l.level === '5m' ? '5-minute rollups' : 'Hourly rollups' }}
          </dt>
          <dd class="font-mono" :data-testid="`disk-level-${l.level}`">
            {{ formatBytes(l.bytes) }}, kept {{ l.retention_days }} days<template v-if="l.watermark"
              >, computed up to {{ formatDateTime(l.watermark) }}</template
            ><template v-else>, not computed yet</template>
          </dd>
        </template>
        <dt class="text-muted-foreground">Growth</dt>
        <dd class="font-mono">
          {{
            disk.bytes_per_day != null
              ? `${formatBytes(disk.bytes_per_day)} a day`
              : 'not enough data to tell yet'
          }}
        </dd>
        <dt class="text-muted-foreground">Free space</dt>
        <dd class="font-mono">
          {{
            disk.free_bytes != null
              ? formatBytes(disk.free_bytes)
              : 'unknown (set the database volume path to see it)'
          }}
        </dd>
        <dt class="text-muted-foreground">Days until full</dt>
        <dd class="font-mono">
          {{
            disk.days_until_full != null
              ? `about ${Math.floor(disk.days_until_full)} days`
              : 'unknown'
          }}
        </dd>
        <dt class="text-muted-foreground">Retention the disk can afford</dt>
        <dd class="font-mono">
          {{
            disk.affordable_days != null
              ? `about ${Math.floor(disk.affordable_days)} days`
              : 'unknown'
          }}
        </dd>
      </dl>
    </section>
  </div>
</template>
