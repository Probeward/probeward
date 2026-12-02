<script setup lang="ts">
import { STATE_PRESENT } from '@/lib/sunburst/present'

// One fill per state: the status colour, and for every state but up a pattern drawn in the
// background colour, so down, warning, anomaly, collection failure, unknown and paused differ in shape
// as well as colour. Arcs and the legend's swatches refer to these by id.
const S = STATE_PRESENT
</script>

<template>
  <defs>
    <pattern id="sb-fill-up" patternUnits="userSpaceOnUse" width="8" height="8">
      <rect width="8" height="8" :style="{ fill: S.up.colour }" />
    </pattern>
    <!-- Down: cross-hatch. -->
    <pattern
      id="sb-fill-down"
      patternUnits="userSpaceOnUse"
      width="6"
      height="6"
      patternTransform="rotate(45)"
    >
      <rect width="6" height="6" :style="{ fill: S.down.colour }" />
      <path d="M0 0V6M0 0H6" class="sb-mark" stroke-width="2.4" />
    </pattern>
    <!-- Collection failure: dots. -->
    <pattern id="sb-fill-failure" patternUnits="userSpaceOnUse" width="6" height="6">
      <rect width="6" height="6" :style="{ fill: S.failure.colour }" />
      <circle cx="3" cy="3" r="1.4" class="sb-mark sb-mark-fill" />
    </pattern>
    <!-- Warning: diagonal stripes. -->
    <pattern
      id="sb-fill-warning"
      patternUnits="userSpaceOnUse"
      width="7"
      height="7"
      patternTransform="rotate(-45)"
    >
      <rect width="7" height="7" :style="{ fill: S.warning.colour }" />
      <path d="M0 0V7" class="sb-mark" stroke-width="2.6" />
    </pattern>
    <!-- Anomaly: stripes the other way from warning, which is the nearest in meaning. -->
    <pattern
      id="sb-fill-anomaly"
      patternUnits="userSpaceOnUse"
      width="7"
      height="7"
      patternTransform="rotate(45)"
    >
      <rect width="7" height="7" :style="{ fill: S.anomaly.colour }" />
      <path d="M0 0V7" class="sb-mark" stroke-width="1.6" />
    </pattern>
    <!-- Unknown: short dashes. -->
    <pattern id="sb-fill-unknown" patternUnits="userSpaceOnUse" width="8" height="6">
      <rect width="8" height="6" :style="{ fill: S.unknown.colour }" />
      <path d="M1 3H5" class="sb-mark" stroke-width="1.6" />
    </pattern>
    <!-- Paused: upright bars, like the pause sign. -->
    <pattern id="sb-fill-paused" patternUnits="userSpaceOnUse" width="6" height="6">
      <rect width="6" height="6" :style="{ fill: S.paused.colour }" />
      <path d="M1.5 0V6" class="sb-mark" stroke-width="1.8" />
    </pattern>
    <pattern id="sb-fill-empty" patternUnits="userSpaceOnUse" width="8" height="8">
      <rect width="8" height="8" :style="{ fill: S.empty.colour }" />
    </pattern>
  </defs>
</template>
