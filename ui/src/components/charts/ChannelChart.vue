<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { use } from 'echarts/core'
import { LineChart } from 'echarts/charts'
import { GridComponent, MarkLineComponent, TooltipComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import VChart from 'vue-echarts'
import type { BandResponse, Limits } from '@/api/types'
import { buildSeries, limitLines, niceAxis, yExtent, type SeriesPoint } from '@/lib/chartData'
import { bandExtent, bandSeries, learningNote } from '@/lib/anomalyBand'
import { readPalette, type ChartPalette } from '@/lib/chartColours'
import { formatAxisNumber, formatNumber } from '@/lib/format'
import { useThemeStore } from '@/stores/theme'

// Only what the charts use is registered, so the rest of ECharts stays out of the bundle.
use([LineChart, GridComponent, TooltipComponent, MarkLineComponent, CanvasRenderer])

const props = defineProps<{
  name: string
  unit: string
  points: SeriesPoint[]
  bucketSecs: number
  from: number
  to: number
  limits: Limits | null | undefined
  /** Timestamps (ms) of failed polls to mark. */
  failures: number[]
  /** The usual range of the channel, when anomaly detection watches it. */
  band?: BandResponse | null
}>()

const theme = useThemeStore()
const palette = ref<ChartPalette | null>(null)
// Colours depend on the theme; read them again whenever it flips.
watch(
  () => theme.theme,
  () => {
    palette.value = readPalette()
  },
  { immediate: true },
)

const series = computed(() => buildSeries(props.points, props.bucketSecs))
const lines = computed(() => limitLines(props.limits))
const empty = computed(() => series.value.avg.every((p) => p[1] === null))
const usual = computed(() => bandSeries(props.band?.points ?? []))
const note = computed(() => learningNote(props.band))
const extent = computed(() => {
  const e = yExtent(series.value, lines.value)
  const b = bandExtent(props.band?.points ?? [])
  if (!e || !b) return e
  return { ...e, min: Math.min(e.min, b.min), max: Math.max(e.max, b.max) }
})
const visibleLines = computed(() => lines.value.filter((l) => !extent.value?.offChart.includes(l)))

function fmt(v: number | null | undefined): string {
  return v === null || v === undefined
    ? 'no value'
    : `${formatNumber(v)}${props.unit ? ` ${props.unit}` : ''}`
}

const option = computed(() => {
  const p = palette.value
  if (!p) return {}
  const ext = extent.value
  const axis = ext ? niceAxis(ext.min, ext.max) : null
  const marks = [
    ...visibleLines.value.map((l) => ({
      yAxis: l.value,
      lineStyle: {
        color: l.side === 'error' ? p.error : p.warn,
        type: 'dashed' as const,
        width: 1,
      },
      label: {
        show: true,
        formatter: `${l.label} ${formatNumber(l.value)}`,
        color: p.text,
        position: 'insideEndTop' as const,
        fontSize: 10,
      },
    })),
    // The newest marks matter most; past a few hundred they merge into a band anyway.
    ...props.failures.slice(-300).map((t) => ({
      xAxis: t,
      lineStyle: { color: p.failure, type: 'solid' as const, width: 1, opacity: 0.55 },
      label: { show: false },
    })),
  ]
  return {
    animation: false,
    grid: { left: 52, right: 14, top: 12, bottom: 24 },
    textStyle: { fontFamily: 'JetBrains Mono Variable, ui-monospace, monospace' },
    xAxis: {
      type: 'time' as const,
      min: props.from,
      max: props.to,
      axisLine: { lineStyle: { color: p.grid } },
      // A chart is a few hundred pixels wide: left to itself the time axis puts a label every five
      // minutes and they run into each other.
      splitNumber: 4,
      axisLabel: { color: p.text, fontSize: 10, hideOverlap: true },
      splitLine: { show: false },
    },
    yAxis: {
      type: 'value' as const,
      min: axis?.min,
      max: axis?.max,
      interval: axis?.interval,
      axisLabel: {
        color: p.text,
        fontSize: 10,
        formatter: (v: number) => (axis ? formatAxisNumber(v, axis.interval) : formatNumber(v)),
      },
      splitLine: { lineStyle: { color: p.grid } },
    },
    tooltip: {
      trigger: 'axis' as const,
      backgroundColor: p.tooltipBg,
      borderColor: p.tooltipBorder,
      textStyle: { color: p.text, fontSize: 12 },
      axisPointer: { type: 'line' as const, lineStyle: { color: p.text } },
      formatter: (params: { dataIndex: number; axisValue: number }[]) => {
        const i = params[0]?.dataIndex ?? 0
        const avg = series.value.avg[i]
        const lo = series.value.min[i]?.[1] ?? null
        const w = series.value.band[i]?.[1] ?? null
        const when = new Date(avg?.[0] ?? params[0]?.axisValue ?? 0).toLocaleString('en-GB', {
          hour12: false,
        })
        if (!avg || avg[1] === null) return `${when}<br/>no data`
        return `${when}<br/>avg ${fmt(avg[1])}<br/>min ${fmt(lo)}<br/>max ${fmt(lo !== null && w !== null ? lo + w : null)}`
      },
    },
    series: [
      // The usual range sits behind the values: a faint shaded area between lower and upper
      // with the usual value as a dashed line, in a colour the amber value line cannot be
      // taken for.
      {
        name: 'usual lower',
        type: 'line' as const,
        data: usual.value.lower,
        stack: 'usual',
        symbol: 'none',
        lineStyle: { opacity: 0 },
        silent: true,
        tooltip: { show: false },
      },
      {
        name: 'usual range',
        type: 'line' as const,
        data: usual.value.width,
        stack: 'usual',
        symbol: 'none',
        lineStyle: { opacity: 0 },
        areaStyle: { color: p.usual, opacity: 0.14 },
        silent: true,
        tooltip: { show: false },
      },
      {
        name: 'usual',
        type: 'line' as const,
        data: usual.value.usual,
        symbol: 'none',
        lineStyle: { color: p.usual, width: 1, type: 'dashed' as const, opacity: 0.5 },
        silent: true,
        tooltip: { show: false },
      },
      {
        name: 'min',
        type: 'line' as const,
        data: series.value.min,
        stack: 'band',
        symbol: 'none',
        lineStyle: { opacity: 0 },
        silent: true,
        tooltip: { show: false },
      },
      {
        name: 'range',
        type: 'line' as const,
        data: series.value.band,
        stack: 'band',
        symbol: 'none',
        lineStyle: { opacity: 0 },
        areaStyle: { color: p.band, opacity: 0.18 },
        silent: true,
      },
      {
        name: 'avg',
        type: 'line' as const,
        data: series.value.avg,
        symbol: series.value.avg.filter((x) => x[1] !== null).length < 40 ? 'circle' : 'none',
        symbolSize: 4,
        lineStyle: { color: p.line, width: 1.5 },
        itemStyle: { color: p.line },
        connectNulls: false,
        markLine: marks.length ? { silent: true, symbol: 'none', data: marks } : undefined,
      },
    ],
  }
})

const label = computed(() => {
  const last = [...series.value.avg].reverse().find((x) => x[1] !== null)
  return last ? fmt(last[1]) : ''
})
</script>

<template>
  <figure class="bg-card border-border rounded-lg border" data-testid="chart">
    <figcaption class="flex items-baseline justify-between px-4 pt-3">
      <span class="font-medium"
        >{{ name
        }}<span v-if="unit" class="text-muted-foreground font-mono text-[0.85rem]">
          ({{ unit }})</span
        ></span
      >
      <span class="text-muted-foreground font-mono text-[0.85rem]">{{ label }}</span>
    </figcaption>
    <p
      v-if="extent?.offChart.length"
      class="text-muted-foreground px-4 font-mono text-[0.78rem]"
      data-testid="off-chart-limits"
    >
      Off the chart: {{ extent.offChart.map((l) => `${l.label} ${fmt(l.value)}`).join(', ') }}
    </p>
    <p
      v-if="note"
      class="text-muted-foreground px-4 font-mono text-[0.78rem]"
      data-testid="learning-note"
    >
      Usual range: {{ note }}
    </p>
    <p
      v-else-if="band && band.points.length"
      class="text-muted-foreground px-4 font-mono text-[0.78rem]"
      data-testid="band-legend"
    >
      Shaded: the usual range for this time ({{ band.mode }} pattern)
    </p>
    <div class="relative h-44 px-2 pb-2">
      <VChart
        v-if="!empty"
        :option="option"
        autoresize
        class="h-full w-full"
        :aria-label="`${name} over time`"
      />
      <p
        v-else
        class="text-muted-foreground absolute inset-0 flex items-center justify-center"
        role="status"
      >
        No values in this time range.
      </p>
    </div>
  </figure>
</template>
